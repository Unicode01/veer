#!/usr/bin/env python3
"""A trimmed veer (docs/EDITIONS.md) on a test machine: one file without the
plugin host and SQLite, with or without the panel, with wan_core, lan_core
and pppoe_client linked in. Runs as root inside netns_wrap.sh; run.sh starts it.

  c0 (DHCP) -- lan0 [router: br-lan, NAT] wan0 (203.0.113.2) -- up

environment: EDITION_VEER, EDITION_FULL, EDITION_PLUGINS (defaults: veer,
veer-full and plugins next to this file). Every check prints PASS or FAIL;
the last line is "RESULT pass=N fail=N".
"""
import glob
import json
import os
import random
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VEER = os.environ.get("EDITION_VEER", HERE + "/veer")
FULL = os.environ.get("EDITION_FULL", HERE + "/veer-full")
PLUGINS = os.environ.get("EDITION_PLUGINS", HERE + "/plugins")
W = os.environ.get("TMPDIR", "/dev/shm") + "/edition"
TOKEN, ADMIN, PORT = "edition-box-token-0123456789abcdef", "edition-box-admin-0123456789abcdef", 18184
# What this run uses; the linked plugins are those "veer version" names.
LINKED = ["lan_core", "pppoe_client", "wan_core"]
passed = failed = 0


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


def wait(what, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.1)
    return False


def api(method, path, body=None, token=TOKEN):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token, "X-Veer-Plugin-Admin": ADMIN})
    try:
        with urllib.request.urlopen(req, timeout=60) as reply:
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def get(path):
    return json.loads(api("GET", path)[1])


class Daemon:
    """veer in a directory of its own, as docs/EDITIONS.md installs it."""

    def __init__(self, binary, name, **config):
        self.binary, self.dir, self.process = binary, f"{W}/{name}", None
        os.makedirs(self.dir, exist_ok=True)
        with open(self.dir + "/config.json", "w") as f:
            json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "web_token": TOKEN, "plugin_admin_token": ADMIN, **config}, f)

    def start(self):
        self.process = subprocess.Popen([self.binary, "--config", "config.json"], cwd=self.dir, stdout=open(self.dir + "/veer.log", "a"), stderr=subprocess.STDOUT,
                                        env=dict(os.environ, VEER_HOT_RESTART_MARKER=self.dir + "/.hot-restart-kernel"))
        def up():
            if self.process.poll() is not None:
                return True
            try:
                return api("GET", "/readyz")[0] == 200 and api("GET", "/api/plugins")[0] == 200
            except OSError:
                return False
        if not wait(up, 60) or self.process.poll() is not None:
            print(self.log()[-3000:])
            sys.exit("the daemon did not come up")
        return self

    def stop(self, how=signal.SIGTERM):
        started = time.time()
        self.process.send_signal(how)
        self.process.wait(60)
        return time.time() - started

    def log(self):
        return open(self.dir + "/veer.log", errors="replace").read()

    def cli(self, *words):
        done = subprocess.run([self.binary, *words, "--install-dir", self.dir], cwd="/", capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def plugins(self):
        return {p["id"]: p["status"] for p in get("/api/plugins")["plugins"] if p["id"] != "veer_core"}

    def tree(self):
        """The daemon's processes: pid and command."""
        rows = [line.split(None, 2) for line in sh("ps", "-eo", "pid,ppid,args", "--no-headers").splitlines()]
        found, more = {str(self.process.pid)}, True
        while more:
            fresh = {pid for pid, parent, _ in rows if parent in found} - found
            more = bool(fresh)
            found |= fresh
        return {pid: args for pid, _, args in rows if pid in found}

    def memory(self):
        """PSS of all of them and the part without a file behind it, MB."""
        total = {"Pss": 0, "Anonymous": 0}
        for pid in self.tree():
            for line in open(f"/proc/{pid}/smaps_rollup"):
                name = line.split(":")[0]
                if name in total:
                    total[name] += int(line.split()[1])
        return {name: round(kb / 1024, 1) for name, kb in total.items()}

    def cpu_ms(self):
        return sum(sum(map(int, open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])) * 10 for pid in self.tree())


def c0(*words):
    return subprocess.run(["ip", "netns", "exec", "c0", *words], capture_output=True, text=True).stdout.strip()


def lease():
    for _ in range(25):
        try:
            found = json.loads(c0(sys.executable, HERE + "/dhcpclient.py", "lease", "eth0", "--timeout", "2", "--hostname", "c0")).get("address")
            if found:
                return found
        except ValueError:
            pass
        time.sleep(0.4)
    return "none"


def reaches_up():
    """c0 opens a connection to the other side of the NAT."""
    return c0(sys.executable, os.path.abspath(__file__), "dial", "203.0.113.1", "7777")


def forwarded():
    """The other side opens a connection to the port forward."""
    return subprocess.run(["ip", "netns", "exec", "up", sys.executable, os.path.abspath(__file__), "dial", "203.0.113.2", "2222"], capture_output=True, text=True).stdout.strip()


def far_side(name):
    class Hello(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(f"{name} sees {self.client_address[0]}\n".encode())

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = daemon_threads = True

    Server(("0.0.0.0", 7777), Hello).serve_forever()


def dial(address, port):
    try:
        with socket.create_connection((address, int(port)), 3) as s:
            s.settimeout(3)
            print(s.recv(100).decode().strip())
    except OSError as err:
        print(err)


def network():
    for ns, dev, address in (("c0", "lan0", None), ("up", "wan0", "203.0.113.1/24")):
        sh("ip", "netns", "add", ns)
        sh("ip", "-n", ns, "link", "set", "lo", "up")
        sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "link", "set", dev, "up")
        sh("ip", "-n", ns, "link", "set", "eth0", "up")
        if address:
            sh("ip", "-n", ns, "addr", "add", address, "dev", "eth0")
    sh("ip", "addr", "add", "203.0.113.2/24", "dev", "wan0")
    sh("ip", "route", "add", "default", "via", "203.0.113.1")
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")


def apply_lan():
    return api("POST", "/api/plugins/lan_core/actions/apply_network", {"payload": {
        "lan_id": "home", "bridge": "br-lan", "ports": ["lan0"], "addresses": ["192.168.1.1/24"], "mtu": 1500,
        "wan_egress_interface": "wan0", "protocol": "tcp+udp+icmp", "auto_egress_nat": True,
        "dhcpv4_enabled": True, "dhcpv4_cidr": "192.168.1.1/24", "dhcpv4_pool_start": "192.168.1.100", "dhcpv4_pool_end": "192.168.1.150"}})


def use_address(address):
    sh("ip", "-n", "c0", "addr", "flush", "dev", "eth0")
    sh("ip", "-n", "c0", "addr", "add", address + "/24", "dev", "eth0")
    sh("ip", "-n", "c0", "route", "replace", "default", "via", "192.168.1.1")


def rules():
    return sorted(rule["in_port"] for rule in get("/api/rules"))


def add_rule(port, out_ip="192.168.1.50"):
    return api("POST", "/api/rules", {"in_interface": "wan0", "in_ip": "203.0.113.2", "in_port": port, "out_interface": "br-lan", "out_ip": out_ip,
                                      "out_port": 7777, "protocol": "tcp", "remark": f"rule {port}"})[0]


def main():
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    network()
    sides = [subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, os.path.abspath(__file__), "far", ns]) for ns in ("c0", "up")]
    veer = Daemon(VEER, "veer")
    try:
        print("--- one file, a config with four lines")
        version = sh(VEER, "version")
        print("     " + next((line.strip() for line in version.splitlines() if "edition" in line), "no edition line"))
        check("version names the edition", all(word in version for word in ["no plugin host", "file store", *LINKED]), True)
        linked = dict.fromkeys(version[version.index(", plugins ") + 10:].splitlines()[0].split(), "active")
        veer.start()
        check("the linked plugins run", (len(linked), veer.plugins()), (len(linked), linked))
        check("in one process", len(veer.tree()), 1)
        panel = "no webui" not in version
        check("the panel" if panel else "no panel", api("GET", "/")[0], 200 if panel else 404)
        page = api("GET", "/api/plugins/lan_core/assets/index.html")
        check("the page of lan_core" if panel else "no page of lan_core", (page[0], "<html" in page[1]), (200, True) if panel else (404, False))
        check("a wrong token", api("GET", "/api/rules", token="wrong")[0], 401)
        check("installs are refused", [api("POST", path, {})[0] for path in ("/api/plugin-packages/stage", "/api/plugins/reload", "/api/plugin-repositories/plan")], [501] * 3)
        check("the database is not SQLite", open(veer.dir + "/forward.db", "rb").read(6) != b"SQLite", True)
        check("only root reads it", oct(os.stat(veer.dir + "/forward.db").st_mode & 0o777), "0o600")
        code, text = veer.cli("plugin", "list")
        check("veer plugin list", (code, [name for name in LINKED if name in text]), (0, LINKED))
        code, text = veer.cli("plugin", "pack")
        check("veer plugin pack says why not", (code != 0, "plugin host" in text), (True, True))

        print("--- a LAN, NAT and a port forward")
        check("lan_core applies the LAN", apply_lan()[0], 200)
        address = lease()
        check("c0 leases from the pool", address.startswith("192.168.1.1"), True)
        use_address(address)
        check("c0 reaches the uplink through the NAT", (wait(lambda: "up sees" in reaches_up(), 15), reaches_up()), (True, "up sees 203.0.113.2"))
        check("add a port forward", add_rule(2222, address), 200)
        check("the uplink reaches c0 through it", wait(lambda: "c0 sees" in forwarded(), 15), True)
        engines = {rule["effective_engine"] for rule in get("/api/rules") if "effective_engine" in rule}
        print(f"     engine: {engines or 'not shown'}")

        print("--- a plugin off and on")
        check("disable pppoe_client", api("POST", "/api/plugins/pppoe_client/state", {"enabled": False})[0], 200)
        check("it is off", wait(lambda: veer.plugins()["pppoe_client"] == "disabled"), True)
        check("enable it", api("POST", "/api/plugins/pppoe_client/state", {"enabled": True})[0], 200)
        check("it runs again", wait(lambda: veer.plugins()["pppoe_client"] == "active"), True)
        threads = len(os.listdir(f"/proc/{veer.process.pid}/task"))
        for _ in range(10):
            api("POST", "/api/plugins/pppoe_client/state", {"enabled": False})
            api("POST", "/api/plugins/pppoe_client/state", {"enabled": True})
        wait(lambda: veer.plugins()["pppoe_client"] == "active")
        check("no threads are left of ten rounds", wait(lambda: len(os.listdir(f"/proc/{veer.process.pid}/task")) <= threads + 2, 15), True)

        print("--- restarts")
        check("a stop takes at most 10 s", veer.stop() < 10, True)
        veer.start()
        check("the plugins are back", veer.plugins() == linked, True)
        check("the rule is back", rules(), [2222])
        check("traffic both ways", wait(lambda: "up sees" in reaches_up() and "c0 sees" in forwarded(), 20), True)
        open(veer.dir + "/.hot-restart-kernel", "w").close()
        veer.stop()
        check("the kernel forwards while the daemon is away", ("up sees" in reaches_up(), "c0 sees" in forwarded()), (True, True))
        veer.start()
        check("and after it", (wait(lambda: "up sees" in reaches_up() and "c0 sees" in forwarded(), 20), veer.plugins() == linked), (True, True))

        print("--- power cuts: kill -9 in the middle of writes")
        stored, port = {2222}, 10000
        for _ in range(8):
            stop = threading.Event()
            done = []
            def write():
                nonlocal port
                while not stop.is_set():
                    port += 1
                    try:
                        if add_rule(port) == 200:
                            done.append(port)
                    except OSError:
                        return
            writer = threading.Thread(target=write)
            writer.start()
            time.sleep(random.uniform(0.3, 1.2))
            veer.process.kill()
            veer.process.wait()
            stop.set()
            writer.join()
            stored |= set(done)
            veer.start()
        kept = set(rules())
        check("every answered write is there", sorted(stored - kept), [])
        check("at most the unanswered one of each round besides", len(kept - stored) <= 8, True)
        print(f"     {len(kept)} rules, forward.db {os.path.getsize(veer.dir + '/forward.db') // 1024} KiB")
        check("traffic both ways", wait(lambda: "up sees" in reaches_up() and "c0 sees" in forwarded(), 20), True)

        print("--- what it takes")
        time.sleep(15)
        before = veer.cpu_ms()
        time.sleep(20)
        print(f"     with {len(kept)} rules: {veer.memory()} MB, idle CPU {(veer.cpu_ms() - before) / 200:.2f}%")
        veer.stop()
        fresh = Daemon(VEER, "fresh").start()
        time.sleep(15)
        before = fresh.cpu_ms()
        time.sleep(20)
        print(f"     fresh: {fresh.memory()} MB, idle CPU {(fresh.cpu_ms() - before) / 200:.2f}%, {len(fresh.tree())} process, file {os.path.getsize(VEER) / 1e6:.1f} MB")
        fresh.stop()
        if os.path.exists(FULL):
            full = Daemon(FULL, "full", plugins_enabled=True, plugins_dataplane_enabled=True, plugins_min_sandbox_level="none")
            for name in LINKED:
                shutil.copytree(f"{PLUGINS}/{name}", f"{full.dir}/plugins/{name}")
            full.start()
            wait(lambda: full.plugins() == dict.fromkeys(LINKED, "active"))
            time.sleep(15)
            before = full.cpu_ms()
            time.sleep(20)
            print(f"     the full edition: {full.memory()} MB, idle CPU {(full.cpu_ms() - before) / 200:.2f}%, {len(full.tree())} processes, file {os.path.getsize(FULL) / 1e6:.1f} MB")
            print(f"     its plugins: {full.plugins()}")
            full.stop()

            print("--- the other edition's database")
            for name, binary, source in (("the trimmed veer refuses SQLite's", VEER, full.dir), ("the full veer refuses the file store's", FULL, veer.dir)):
                other = f"{W}/other"
                shutil.rmtree(other, ignore_errors=True)
                os.makedirs(other)
                for path in glob.glob(source + "/forward.db*") + [source + "/config.json"]:
                    shutil.copy(path, other)
                data = open(other + "/forward.db", "rb").read()
                run = subprocess.run([binary, "--config", "config.json"], cwd=other, capture_output=True, text=True, timeout=60)
                print("     " + (run.stdout + run.stderr).strip().splitlines()[-1][:200])
                check(name, (run.returncode != 0, open(other + "/forward.db", "rb").read() == data), (True, True))
        check("SQLite is what the full veer writes", not os.path.exists(FULL) or sqlite3.connect(f"{W}/full/forward.db").execute("pragma quick_check").fetchone()[0] == "ok", True)
    finally:
        if veer.process and veer.process.poll() is None:
            veer.stop()
        for side in sides:
            side.kill()
        text = veer.log()
        print("panic lines in the log:", text.lower().count("panic"))
        for line in text.splitlines()[-400:]:
            if " error" in line.lower() or "fail" in line.lower():
                print("     | " + line[:220])
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={passed} fail={failed}")
    sys.exit(failed > 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["far"]:
        far_side(sys.argv[2])
    elif sys.argv[1:2] == ["dial"]:
        dial(sys.argv[2], sys.argv[3])
    else:
        main()
