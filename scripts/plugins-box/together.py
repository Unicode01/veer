#!/usr/bin/env python3
"""The plugins of a router together with a real daemon: lan_core, wan_core,
multiwan, firewall, qos and vpn_core on two lines, with the device table's
limits and blocks. Every other rig here looks at one of them alone. Runs as
root inside netns_wrap.sh; run.sh starts it.

  c0 192.168.1.10 2001:db8:1::10 -- lan0 \\             / wan0 -- one  (the default line)
  c1 192.168.1.11 2001:db8:1::11 -- lan1 -- [br-lan] --- wan1 -- two  (NPTv6, wan_core's session "two")
  c2 192.168.1.12 2001:db8:1::12 -- lan2 /             \\ veerwg1 ~~ vps (behind one)

  c0 uses the pool of multiwan (one, and two when one is down), c1 is sent to
  two by a rule, c2 to the WireGuard exit by vpn_core. The firewall drops all
  that arrives on both lines but replies. qos shapes both lines. one, two and
  vps own every destination and answer with their name, so an answer says
  which way it went. two routes back only the prefix it delegated.

What is checked: the way of every client in IPv4 and IPv6, replies through the
firewall and nothing else, a limit on the line that translates and blocks on
the other ways beside the shaping, lines that fail, a prefix that changes with a redial, a hot restart
with open connections, and a backup that brings all of it back.

  together  all of it with the daemon of this tree
  pppoe     the same with line two dialled over PPPoE (accel-ppp in two): its
            prefix is delegated by DHCPv6, a redial brings another one, and
            the firewall and qos work on the port the frames leave by
  upgrade   the same configuration made by an earlier release (old/), then a
            hot restart to this tree, as deploy.sh does it

environment: PB_VEER (the daemon), PB_PLUGINS, PB_OLD (a directory with veer
and plugins/ of the earlier release), PB_ACCEL (accel-pppd), PB_OUT. Every check prints PASS or FAIL;
the last line is "RESULT pass=N fail=N".
"""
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
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VEER = os.environ.get("PB_VEER", HERE + "/veer")
PLUGINS = os.environ.get("PB_PLUGINS", HERE + "/plugins")
OLD = os.environ.get("PB_OLD", HERE + "/old")
ACCEL = os.environ.get("PB_ACCEL", "/opt/accel-ppp/sbin/accel-pppd")
W = os.environ.get("TMPDIR", "/dev/shm") + "/together"
MARKER = W + "/.hot-restart-kernel"
TOKEN, ADMIN, PORT = "plugins-box-token-0123456789abc", "plugins-box-admin-0123456789abc", 18185
NAMES = ["lan_core", "wan_core", "multiwan", "firewall", "qos", "vpn_core"]
SRV4, SRV6 = "8.8.8.8", "2606:4700::1"
LAN6, PD1, PD2 = "2001:db8:1::/64", "2001:db8:b1::/56", "2001:db8:b2::/56"
MACS = {f"c{n}": f"02:00:00:00:05:0{n}" for n in range(3)}
CLIENTS = tuple(MACS)
WAYS = {"c0": "one one one", "c1": "two two two", "c2": "vps none none"}
OUT = ""
ppp = False  # line two is a PPPoE line
passed = failed = 0


# --- the far side: TCP and UDP echo servers, one pair per namespace ----------------
def far_side(name):
    class Tcp(socketserver.BaseRequestHandler):
        def handle(self):
            peer = self.client_address[0].removeprefix("::ffff:")
            self.request.sendall(f"{name} {peer}\n".encode())
            try:
                while data := self.request.recv(65536):
                    self.request.sendall(data)
            except OSError:
                pass

    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(name.encode(), self.client_address)

    class TcpServer(socketserver.ThreadingTCPServer):
        address_family, allow_reuse_address, daemon_threads = socket.AF_INET6, True, True

    class UdpServer(socketserver.UDPServer):
        address_family = socket.AF_INET6

    threading.Thread(target=TcpServer(("::", 7777), Tcp).serve_forever, daemon=True).start()
    UdpServer((SRV6, 7777), Udp).serve_forever()


# --- a client ------------------------------------------------------------------------
def connect(address, timeout=1.5):
    s = socket.create_connection((address, 7777), timeout)
    s.settimeout(timeout)
    return s, s.recv(100).decode().split()


def client(command, *args):
    if command == "way":  # which side answers: TCP to each address, or UDP
        address, protocol = args
        try:
            if protocol == "tcp":
                with connect(address)[0]:
                    pass
                print(" ".join(connect(address)[1]))
            else:
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.settimeout(1.5)
                s.sendto(b"?", (address, 7777))
                print(s.recv(100).decode())
        except OSError:
            print("none")
    elif command == "held":  # a connection that talks until the file appears
        stop, address = args
        s, answer = connect(address, 3)
        s.settimeout(15)
        beats, gap, at, last, error = 0, 0.0, 0.0, time.time(), ""
        try:
            while not os.path.exists(stop):
                s.sendall(b"beat")
                if s.recv(4) != b"beat":
                    raise OSError("closed")
                now = time.time()
                if now - last > gap:
                    gap, at = now - last, last
                last, beats = now, beats + 1
                time.sleep(0.02)
        except OSError as err:
            error = repr(err)
        print(json.dumps({"way": answer[0], "beats": beats, "gap_ms": round(gap * 1000), "at": time.strftime("%H:%M:%S", time.localtime(at)), "error": error}))
    elif command == "loop":  # new connections until the file appears: who answered
        stop, *addresses = args
        seen = {}
        while not os.path.exists(stop):
            for address in addresses:
                try:
                    s, answer = connect(address)
                    s.close()
                except OSError:
                    answer = ["none"]
                seen[answer[0]] = seen.get(answer[0], 0) + 1
            time.sleep(0.02)
        print(json.dumps(seen))
    elif command == "listen":  # says when something from outside gets in
        s = socket.create_server((args[0], 7778), family=socket.AF_INET6)
        s.settimeout(float(args[1]))
        print("ready", flush=True)
        try:
            print("in from", s.accept()[1][0])
        except OSError:
            print("nothing")


# --- the rig ---------------------------------------------------------------------------
def sh(*words, **more):
    done = subprocess.run(words, capture_output=True, text=True, **more)
    if done.returncode:
        raise RuntimeError(f"{' '.join(words)}: {done.stderr.strip()}")
    return done.stdout


def ip(ns, words):
    return sh("ip", *(["-n", ns] if ns else []), *words.split())


def inside(ns, *words, background=False):
    command = ["ip", "netns", "exec", ns, sys.executable, os.path.abspath(__file__), "client", *words]
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True) if background else sh(*command).strip()


def check(what, got, want):
    global passed, failed
    good = want(got) if callable(want) else got == want
    passed, failed = passed + good, failed + (not good)
    print(f"{'PASS' if good else 'FAIL'} {what}: {got}" + ("" if good or callable(want) else f", want {want}"), flush=True)


def wait(what, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.3)
    return False


def settles(what, get, want, seconds=20):
    """The value once it is what it should be, or the last one."""
    wait(lambda: get() == want, seconds)
    check(what, get(), want)


def api(method, path, body=None, raw=None):
    data = raw if raw is not None else None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method, data=data, headers={
        "Authorization": "Bearer " + TOKEN, "X-Veer-Plugin-Admin": ADMIN, "Content-Type": "application/gzip" if raw is not None else "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as reply:
            blob = reply.read()
            return reply.status, blob if reply.headers.get_content_type() != "application/json" else json.loads(blob or b"null")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()[:600]


def must(method, path, body=None, raw=None):
    code, reply = api(method, path, body, raw)
    if code >= 300:
        raise RuntimeError(f"{method} {path}: {code} {reply}")
    return reply


def act(plugin, action, **payload):
    return (must("POST", f"/api/plugins/{plugin}/actions/{action}", {"payload": payload}) or {}).get("result")


def put(plugin, resource, key, **data):
    path = f"/api/plugins/{plugin}/resources/{resource}"
    body = {"data": data, "enabled": True}
    if api("PUT", f"{path}/{key}", body)[0] == 404:
        must("POST", path, {"key": key, **body})


def policy(name, **fields):
    must("PUT", f"/api/devices/{MACS[name]}/policy", fields)


def way(name, address=SRV4, protocol="tcp"):
    return inside(name, "way", address, protocol).split()[0]


def ways(name):
    return " ".join((way(name), way(name, SRV6), way(name, SRV6, "udp")))


def rate(name, six, down=False, seconds=6):
    """Mbit/s of goodput at the receiver, without the first 2 seconds."""
    out = sh("ip", "netns", "exec", name, "iperf3", "-6" if six else "-4", "-c", SRV6 if six else SRV4, "-t", str(seconds), "-O", "2", "-J", *(["-R"] if down else []))
    return round(json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6, 1)


def near(low, high):
    return lambda got: low <= got <= high


def qdisc(dev):
    return json.loads(sh("tc", "-j", "qdisc", "show", "dev", dev, "root"))[0]["kind"]


def knocks():
    """What a stranger on line two reaches: c1 by its mapped address, and the
    router, which would refuse. Only replies may come in."""
    mapped = inside("c1", "way", SRV6, "tcp").split()[-1]
    door = inside("c1", "listen", "2001:db8:1::11", "3", background=True)
    door.stdout.readline()
    code = "import socket, sys\ntry: socket.create_connection((sys.argv[1], 7778), 1); print('open')\nexcept OSError as e: print(type(e).__name__)"
    at = [sh("ip", "netns", "exec", "two", sys.executable, "-c", code, address).strip() for address in (mapped, "198.18.0.2" if ppp else "198.51.100.2")]
    return *at, door.communicate(timeout=10)[0].strip()


daemon = None


def start(binary=VEER):
    global daemon
    daemon = subprocess.Popen([binary, "-config", W + "/config.json"], cwd=W, env=dict(os.environ, VEER_HOT_RESTART_MARKER=MARKER),
                              stdout=open(OUT + "/veer.log", "a"), stderr=subprocess.STDOUT)
    up = wait(lambda: daemon.poll() is not None or listening(), 60)
    if not up or daemon.poll() is not None:
        raise RuntimeError("the daemon did not come up:\n" + open(OUT + "/veer.log").read()[-2000:])


def listening():
    try:
        return api("GET", "/api/plugins")[0] == 200
    except OSError:
        return False


def stop(hot):
    if hot:
        open(MARKER, "w").close()
    daemon.send_signal(signal.SIGTERM)
    daemon.wait(60)


def network():
    for ns in (*CLIENTS, "one", "two", "vps"):
        sh("ip", "netns", "add", ns)
        ip(ns, "link set lo up")
    links = [(f"lan{n}", f"c{n}", "eth0") for n in range(3)] + [("wan0", "one", "eth0"), ("wan1", "two", "eth0")]
    for dev, ns, peer in links:
        ip("", f"link add {dev} type veth peer name {peer} netns {ns}")
        ip("", f"link set {dev} up")
        ip(ns, f"link set {peer} up")
    ip("one", "link add vps0 type veth peer name eth0 netns vps")
    ip("one", "link set vps0 up")
    ip("vps", "link set eth0 up")
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.disable_ipv6=0", "net.ipv6.conf.wan0.disable_ipv6=0", "net.ipv6.conf.wan1.disable_ipv6=0",
       "net.ipv6.conf.all.forwarding=1")
    sh("ip", "netns", "exec", "one", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    rows = [("", "addr add 203.0.113.2/24 dev wan0"), ("", "addr add 2001:db8:f1::2/64 dev wan0 nodad"),
            ("", "route add default via 203.0.113.1 metric 100"), ("", "route add default via 2001:db8:f1::1 metric 100"),
            ("one", "addr add 203.0.113.1/24 dev eth0"), ("one", "addr add 2001:db8:f1::1/64 dev eth0 nodad"), ("one", f"route add {LAN6} via 2001:db8:f1::2"),
            ("one", "addr add 192.0.2.1/24 dev vps0"), ("vps", "addr add 192.0.2.2/24 dev eth0"), ("vps", "route add default via 192.0.2.1")]
    if not ppp:
        rows += [("", "addr add 198.51.100.2/24 dev wan1"), ("", "addr add 2001:db8:f2::2/64 dev wan1 nodad"),
                 ("two", "addr add 198.51.100.1/24 dev eth0"), ("two", "addr add 2001:db8:f2::1/64 dev eth0 nodad"),
                 ("two", f"route add {PD1} via 2001:db8:f2::2"), ("two", f"route add {PD2} via 2001:db8:f2::2"),
                 ("", "route add default via 198.51.100.1 metric 200"), ("", "route add default via 2001:db8:f2::1 metric 200")]
    for name, mac in MACS.items():
        n = 10 + int(name[1])
        ip(name, f"link set eth0 address {mac}")
        rows += [(name, f"addr add 192.168.1.{n}/24 dev eth0"), (name, f"addr add 2001:db8:1::{n}/64 dev eth0 nodad"), (name, "route add default via 192.168.1.1"),
                 (name, "route add default via 2001:db8:1::1")]
    rows += [(ns, words) for ns in ("one", "two", "vps") for words in (f"addr add {SRV4}/32 dev lo", f"addr add {SRV6}/128 dev lo nodad")]
    for ns, words in rows:
        ip(ns, words)
    router, vps = (sh("wg", "genkey").strip() for _ in range(2))
    public = [sh("wg", "pubkey", input=key + "\n").strip() for key in (router, vps)]
    with open(W + "/vps.key", "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        f.write(vps + "\n")
    ip("vps", "link add wg0 type wireguard")
    sh("ip", "netns", "exec", "vps", "wg", "set", "wg0", "listen-port", "51820", "private-key", W + "/vps.key", "peer", public[0], "allowed-ips", "10.77.0.1/32")
    ip("vps", "addr add 10.77.0.2/24 dev wg0")
    ip("vps", "link set wg0 up")
    return router, public[1]


def server(prefix):
    """The PPPoE server of line two, which delegates networks of one prefix."""
    server.stop()
    with open(W + "/chap-secrets", "w") as f:
        f.write("pb * pb 198.18.0.2\n")
    with open(W + "/accel.conf", "w") as f:
        f.write(f"""[modules]
log_file
pppoe
auth_pap
chap-secrets
ippool
ipv6pool
ipv6_nd
ipv6_dhcp
[core]
log-error={OUT}/accel-core.log
thread-count=2
[common]
single-session=replace
[ppp]
verbose=1
min-mtu=1280
mtu=1492
mru=1492
ipv4=require
ipv6=require
ipv6-intf-id=0:0:0:1
ipv6-peer-intf-id=0:0:0:2
ipv6-accept-peer-intf-id=1
lcp-echo-interval=10
lcp-echo-failure=6
unit-cache=0
[pppoe]
verbose=1
interface=eth0
ac-name=pb
[ip-pool]
gw-ip-address=198.18.0.1
198.18.0.2-9
[chap-secrets]
gw-ip-address=198.18.0.1
chap-secrets={W}/chap-secrets
[ipv6-pool]
2001:db8:f2::/48,64
delegate={prefix.split("::")[0]}00::/48,56
[ipv6-dhcp]
verbose=1
pref-lifetime=3600
valid-lifetime=7200
route-via-gw=1
[ipv6-nd]
verbose=1
AdvManagedFlag=1
AdvOtherConfigFlag=1
[log]
log-file={OUT}/accel.log
log-emerg={OUT}/accel-emerg.log
level=5
""")
    server.process = subprocess.Popen(["ip", "netns", "exec", "two", ACCEL, "-c", W + "/accel.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def server_stop():
    """accel-pppd ends its sessions, with a PADT each, before it exits."""
    if server.process and server.process.poll() is None:
        server.process.terminate()
        try:
            server.process.wait(10)
        except subprocess.TimeoutExpired:
            server.process.kill()
            server.process.wait()


server.process, server.stop = None, server_stop


def dial():
    server(PD1)
    wan = {"wan_id": "two", "profile_key": "two"}
    act("wan_core", "prepare_handoff", **wan, driver="pppoe", driver_plugin="pppoe_client", state="prepared", usable=False, real_interface="wan1",
        local_interface="veerl2", pipeline_interface="veerp2", handoff_mode="segmented_veth", mtu=1492, install_default_route=False)
    act("pppoe_client", "dial", **wan, interface="wan1", local_interface="veerl2", pipeline_interface="veerp2", username="pb", password="pb", auth="pap",
        negotiate_ipv4=True, negotiate_ipv6=True, request_ipv6_address=True, request_ipv6_router=True, request_pd=True, auto_redial=True, install_tunnel=True,
        send_padt=False, wan_core_sync=True, wan_core_required=True, wan_core_apply=True)


def session(prefix):
    """Line two as its client tells wan_core about it: a new prefix is what a
    redial brings. The line itself is wan1; wan_core only manages links of its
    own, so its boundary here is one that nothing uses."""
    if ppp:
        return server(prefix) if prefix else None
    act("wan_core", "apply_session", wan_id="two", profile_key="two", driver="static", state="up", usable=True, real_interface="wan1", wan_interface="wan1",
        local_interface="veerl2", handoff_mode="direct", mtu=1500, pd_prefix=prefix)


def firewall_apply():
    token = act("firewall", "check")["token"]
    act("firewall", "apply", accept_warnings=token)
    act("firewall", "confirm")


def rules_of_multiwan(on):
    put("multiwan", "rules", "c1", name="c1", enabled=on, priority=10, match_type="mac", match_value=MACS["c1"], action="wan", target_wan="two", fallback="pool")


def shape(on):
    put("qos", "settings", "default", enabled=on, lines=[
        {"interface": "wan0", "link": "ethernet", "upload_kbps": 60000, "download_kbps": 80000},
        {"interface": "wan1", "link": "pppoe" if ppp else "ethernet", "upload_kbps": 30000, "download_kbps": 40000}])


def configure(router_key, vps_public, old):
    for name in NAMES:
        must("POST", f"/api/plugins/{name}/state", {"enabled": True})
    act("lan_core", "apply_network", lan_id="lan", bridge="br-lan", ports=["lan0", "lan1", "lan2"], addresses=["192.168.1.1/24"], mtu=1500,
        wan_egress_interface="wan0", protocol="tcp+udp+icmp", auto_egress_nat=True, dhcpv4_enabled=False)
    ip("", "addr add 2001:db8:1::1/64 dev br-lan nodad")
    dial() if ppp else session(PD1)
    put("multiwan", "settings", "default", enabled=True, lan_interfaces=["br-lan"], ipv6_lan_prefix=LAN6, sticky_mode="src_ip", fail_policy="fallback")
    put("multiwan", "wans", "one", name="one", enabled=True, interface="wan0", slot=1, tier=1, ipv6_mode="route", probe_mode="link")
    put("multiwan", "wans", "two", name="two", enabled=True, interface="" if ppp else "wan1", wan_id="two", slot=2, tier=2, ipv6_mode="nptv6",
        **({"probe_mode": "link"} if old else {"probe_mode": "ping", "probe_targets": [SRV4], "interval_seconds": 10}))
    rules_of_multiwan(True)
    act("multiwan", "apply")
    must("POST", "/api/plugins/vpn_core/resources/profiles", {"key": "box", "enabled": True, "data": {
        "driver": "wireguard", "slot": 1, "mtu": 1420, "addresses": ["10.77.0.1/32"],
        "peers": [{"public_key": vps_public, "endpoint": "192.0.2.2:51820", "allowed_ips": ["0.0.0.0/0"], "keepalive": 5}]}})
    act("vpn_core", "set_key", key="box", value=router_key)
    act("vpn_core", "apply", key="box")
    act("vpn_core", "steering_apply", plan={"interfaces": ["br-lan"], "bypass": [], "rules": [
        {"id": "r1", "match": "mac", "value": MACS["c2"], "action": "exit", "exit": "box", "ipv6": "block", "enabled": True}]})
    put("firewall", "settings", "default", interfaces=["wan0", "wan1"], connection_tracking=True, confirm_timeout_seconds=60)
    put("firewall", "policies", "all", name="all", protocol="any", default_action="drop")
    firewall_apply()
    shape(True)


def state(what, blocked=(), prefix=PD1):
    """Everything at once: the ways, the firewall, the shaping."""
    for name, want in WAYS.items():
        settles(f"{what}: {name} by TCP, TCP over IPv6, UDP over IPv6", lambda n=name: ways(n), "none none none" if name in blocked else want)
    if "c1" not in blocked:
        source = inside("c1", "way", SRV6, "tcp").split()[-1]
        check(f"{what}: line two sees its own prefix", source, lambda got: got.startswith(prefix.split("::")[0]))
        check(f"{what}: a stranger on line two gets in nowhere", knocks(), ("TimeoutError", "TimeoutError", "nothing"))
    check(f"{what}: both lines and the LAN are shaped", [qdisc(dev) for dev in ("wan0", "wan1", "br-lan")], ["cake"] * 3)


def held(what, change, clients, longest_ms=1000):
    """Open connections through the change, IPv4 of all and IPv6 where there is
    any, and new ones, none of which may take another way."""
    held.count += 1
    end = f"{W}/stop-{held.count}"
    open_ones = {(name, address): inside(name, "held", end, address, background=True) for name in clients for address in (SRV4, SRV6) if (name, address) != ("c2", SRV6)}
    loops = {name: inside(name, "loop", end, *((SRV4,) if name == "c2" else (SRV4, SRV6)), background=True) for name in clients}
    held.background += [*open_ones.values(), *loops.values()]
    time.sleep(1)
    change()
    time.sleep(3)
    open(end, "w").close()
    for (name, address), process in open_ones.items():
        got = json.loads(process.communicate(timeout=30)[0] or '{"error": "no connection", "gap_ms": -1}')
        check(f"{what}: the open connection of {name} to {address}, its longest gap in ms and when", (got["error"], got["gap_ms"], got.get("at")), lambda g: g[0] == "" and g[1] < longest_ms)
    for name, process in loops.items():
        seen = json.loads(process.communicate(timeout=30)[0] or "{}")
        check(f"{what}: new connections of {name} all went {WAYS[name].split()[0]}", seen, lambda g, n=name: set(g) - {"none"} == {WAYS[n].split()[0]} and g.get("none", 0) < 5)


held.background, held.count = [], 0


def limits(what):
    """10 Mbit/s for c1, on the line that translates, beside c0 without one."""
    for six in (True, False):
        for down in (False, True):
            check(f"{what}: c1 at 10 Mbit/s, IPv{6 if six else 4} {'down' if down else 'up'}", rate("c1", six, down), near(8.5, 10.6))


def failover():
    ip("one", "link set eth0 down")
    settles("line one fails: c0 goes to two, IPv6 too", lambda: ways("c0"), "two two two", 30)
    check("line one fails: c1 stays", ways("c1"), "two two two")
    ip("one", "link set eth0 up")
    # The kernel took the routes of the line with it; the line's client sets them again.
    for words in ("route replace default via 203.0.113.1 metric 100", "addr replace 2001:db8:f1::2/64 dev wan0 nodad", "route replace default via 2001:db8:f1::1 metric 100"):
        ip("", words)
    ip("one", "addr replace 2001:db8:f1::1/64 dev eth0 nodad")
    ip("one", f"route replace {LAN6} via 2001:db8:f1::2")
    settles("line one is back: c0 too", lambda: ways("c0"), "one one one", 30)

    # Three checks that fail would take half a minute.
    ip("two", "link set eth0 down")
    settles("the cable of line two is out: c1 goes to one", lambda: ways("c1"), "one one one", 6)
    check("the cable of line two is out: c0 stays", ways("c0"), "one one one")
    ip("two", "link set eth0 up")
    if not ppp:
        for ns, words in (("two", "addr replace 2001:db8:f2::1/64 dev eth0 nodad"), ("", "addr replace 2001:db8:f2::2/64 dev wan1 nodad"),
                          ("two", f"route replace {PD1} via 2001:db8:f2::2"), ("two", f"route replace {PD2} via 2001:db8:f2::2"),
                          ("", "route replace default via 198.51.100.1 metric 200"), ("", "route replace default via 2001:db8:f2::1 metric 200")):
            ip(ns, words)
    settles("line two is back: c1 too", lambda: ways("c1"), "two two two", 120 if ppp else 30)
    told = [(event["kind"], event["wan"]) for event in act("multiwan", "events")["events"] if event["wan"] in ("one", "two")]
    check("the page tells of both, once each", told[:4], [("recovery", "two"), ("failover", "two"), ("recovery", "one"), ("failover", "one")])


def together():
    state("at first")
    check("without a limit c1 uploads what the line allows, IPv6 Mbit/s", rate("c1", True), near(20, 31))
    policy("c1", upload_kbps=10000, download_kbps=10000)
    limits("a limit")
    check("c0 beside it uploads what its line allows, Mbit/s", rate("c0", True), near(40, 62))

    policy("c2", blocked=True)
    settles("c2 is blocked: its exit answers no more", lambda: ways("c2"), "none none none", 5)
    policy("c0", blocked=True)
    settles("c0 is blocked too", lambda: ways("c0"), "none none none", 5)
    policy("c0", blocked=False)
    settles("c0 is free again", lambda: ways("c0"), "one one one", 5)

    print("--- a line that fails")
    failover()

    print("--- a redial with another prefix")
    session("")
    time.sleep(1.5)
    session(PD2)
    settles("line two sees the new prefix", lambda: inside("c1", "way", SRV6, "tcp").split()[-1].startswith("2001:db8:b2"), True, 60)
    state("after the redial", blocked=("c2",), prefix=PD2)

    print("--- a hot restart")
    policy("c2", blocked=False)
    settles("c2 is free: its exit works", lambda: ways("c2"), WAYS["c2"])
    held("a hot restart", lambda: (stop(True), start(), os.remove(MARKER)), CLIENTS)
    state("after the hot restart", prefix=PD2)

    print("--- a backup, then other settings")
    policy("c2", blocked=True)
    export = must("POST", "/api/settings/backup/export", {"include_secrets": True})
    blob = must("GET", export["url"])
    policy("c2", blocked=False)
    policy("c1", upload_kbps=0, download_kbps=0)
    rules_of_multiwan(False)
    act("multiwan", "apply")
    shape(False)
    settles("without the rule c1 uses the pool", lambda: ways("c1"), "one one one")
    settles("c2 is back on its exit", lambda: way("c2"), "vps")
    settles("nothing is shaped", lambda: "cake" in [qdisc(dev) for dev in ("wan0", "wan1", "br-lan")], False)

    print("--- the backup restored")
    candidate = must("POST", "/api/settings/backup/upload?name=together.tar.gz", raw=blob)["candidate"]
    must("POST", "/api/settings/backup/restore", {"id": candidate["id"], "panel_access": False})
    stop(False)
    start()
    settles("the restore was applied", lambda: (must("GET", "/api/settings/backup").get("last_restore") or {}).get("outcome"), "applied", 40)
    settles("c1 is on line two again", lambda: ways("c1"), "two two two", 40)
    state("restored", blocked=("c2",), prefix=PD2)
    limits("restored")
    policy("c2", blocked=False)
    settles("c2 is free: its exit works", lambda: way("c2"), "vps")


def upgrade():
    """What deploy.sh does: the plugins and the daemon of this tree, then a
    hot restart. Before it the replies to IPv6 of line two do not pass the
    firewall (the release records the LAN's address)."""
    versions = lambda: {p["id"]: p["version"] for p in must("GET", "/api/plugins")["plugins"] if p["id"] in NAMES}
    before = versions()
    settles("the release: c0", lambda: ways("c0"), "one one one", 40)
    settles("the release: c2", lambda: ways("c2"), "vps none none", 40)
    print("     the release: c1", ways("c1"))
    policy("c1", upload_kbps=10000, download_kbps=10000)
    policy("c2", blocked=True)

    def change():
        stop(True)
        for name in NAMES:
            shutil.rmtree(f"{W}/plugins/{name}")
            shutil.copytree(f"{PLUGINS}/{name}", f"{W}/plugins/{name}")
        start()
        os.remove(MARKER)
    held("the upgrade", change, ("c0",), 5000)
    print("     from", before, "to", versions())
    check("every plugin runs", [p["id"] for p in must("GET", "/api/plugins")["plugins"] if p["id"] in NAMES and p["status"] != "active"], [])
    state("upgraded", blocked=("c2",))
    limits("upgraded")
    policy("c2", blocked=False)
    settles("c2 is free: its exit works", lambda: way("c2"), "vps")
    print("--- and a hot restart of the new one")
    held("a hot restart", lambda: (stop(True), start(), os.remove(MARKER)), CLIENTS)
    state("after it")


def main(run):
    global OUT, ppp
    ppp = run == "pppoe"
    if ppp:
        NAMES.insert(2, "pppoe_client")
    OUT = os.environ.get("PB_OUT", f"{HERE}/out-{run}")
    for path in (W, OUT):
        shutil.rmtree(path, ignore_errors=True)
        os.makedirs(path)
    old = run == "upgrade"
    for name in NAMES:
        shutil.copytree(f"{OLD}/plugins/{name}" if old else f"{PLUGINS}/{name}", f"{W}/plugins/{name}")
    keys = network()
    with open(W + "/config.json", "w") as f:
        json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "web_token": TOKEN, "plugin_admin_token": ADMIN, "web_tls": False, "plugins_enabled": True,
                   "plugins_dataplane_enabled": True, "plugins_min_sandbox_level": "none", "plugins_dir": W + "/plugins", "default_engine": "auto", "device_table": True}, f)
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, os.path.abspath(__file__), "far", ns]) for ns in ("one", "two", "vps")]
    sides += [subprocess.Popen(["ip", "netns", "exec", ns, "iperf3", "-s"], stdout=subprocess.DEVNULL) for ns in ("one", "two", "vps")]
    try:
        start(OLD + "/veer" if old else VEER)
        configure(*keys, old)
        (upgrade if old else together)()
    except Exception as err:  # what is left cannot be checked
        check("the run went through", repr(err), "")
    finally:
        for process in held.background:
            if process.poll() is None:
                process.kill()
        if daemon and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(60)
        server.stop()
        for process in sides:
            process.kill()
        print("panic lines in the daemon log:", open(OUT + "/veer.log").read().lower().count("panic"))
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={passed} fail={failed}")
    sys.exit(bool(failed))


if __name__ == "__main__":
    if sys.argv[1] == "far":
        far_side(sys.argv[2])
    elif sys.argv[1] == "client":
        client(*sys.argv[2:])
    else:
        main(sys.argv[1])
