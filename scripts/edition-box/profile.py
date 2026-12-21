#!/usr/bin/env python3
"""Builds of the embedded edition that differ only in their Cargo profile,
side by side on a test machine: the time the management API takes to
answer, the time a rule takes to write, the size of the file and the memory
of the daemon. Runs as root inside netns_wrap.sh; run.sh starts it
("run.sh profile").

  c0 -- lan0 [router: br-lan, NAT] wan0 (203.0.113.2) -- up

The builds take turns, each round in another order, each time a daemon of
its own from a fresh directory, so drift of the machine falls on all of
them alike. In a round a build:
  - answers PROFILE_GETS requests of each of four GETs over one kept-alive
    connection: /readyz, /api/rules, /api/kernel/runtime?refresh=1 and
    /api/plugins (latency per request, as the client sees it);
  - writes PROFILE_RULES port forwards one after the other (latency per
    write), and answers /api/rules with all of them.

environment: PROFILE_BUILDS ("name=file name=file ...", default
"s=veer-s z=veer-z unwind=veer-unwind" next to this file), PROFILE_ROUNDS
(5), PROFILE_GETS (300), PROFILE_RULES (100).
Lines "AB <round> <build> <metric> <value>" are the samples, "MEDIAN" lines
the medians over the rounds, "DELTA" lines the second build against the
first. The last line is "RESULT pass=N fail=N".
"""
import http.client
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("TMPDIR", "/dev/shm") + "/profile"
TOKEN, PORT = "profile-box-token-0123456789abcdef", 18185
BUILDS = [item.split("=", 1) for item in os.environ.get("PROFILE_BUILDS", "s=veer-s z=veer-z unwind=veer-unwind").split()]
BUILDS = [(name, path if path.startswith("/") else f"{HERE}/{path}") for name, path in BUILDS]
ROUNDS = int(os.environ.get("PROFILE_ROUNDS", "5"))
GETS = int(os.environ.get("PROFILE_GETS", "300"))
RULES = int(os.environ.get("PROFILE_RULES", "100"))
GET_PATHS = ["/readyz", "/api/rules", "/api/kernel/runtime?refresh=1", "/api/plugins"]
passed = failed = 0
samples_seen = []


def sh(*words):
    return subprocess.run(words, check=True, capture_output=True, text=True).stdout


def check(what, ok, detail):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(f"{'PASS' if ok else 'FAIL'} {what}: {detail}", flush=True)


class Client:
    """One kept-alive connection to the daemon."""

    def __init__(self):
        self.conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)

    def call(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + TOKEN}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        started = time.perf_counter()
        self.conn.request(method, path, body=data, headers=headers)
        reply = self.conn.getresponse()
        payload = reply.read()
        return reply.status, payload, time.perf_counter() - started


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


def start(binary, name):
    directory = f"{W}/{name}"
    shutil.rmtree(directory, ignore_errors=True)
    os.makedirs(directory)
    with open(directory + "/config.json", "w") as f:
        json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "api_key": TOKEN}, f)
    process = subprocess.Popen([binary, "--config", "config.json"], cwd=directory, stdout=open(directory + "/veer.log", "a"), stderr=subprocess.STDOUT)
    end = time.time() + 60
    while time.time() < end and process.poll() is None:
        try:
            if Client().call("GET", "/api/plugins")[0] == 200:
                return process
        except OSError:
            pass
        time.sleep(0.1)
    print(open(directory + "/veer.log", errors="replace").read()[-3000:])
    sys.exit(f"{name}: the daemon did not come up")


def sample(line):
    samples_seen.append(line)
    print(line, flush=True)


def pss_mb(pid):
    for line in open(f"/proc/{pid}/smaps_rollup"):
        if line.startswith("Pss:"):
            return int(line.split()[1]) / 1024
    return 0.0


def one(round_no, name, binary):
    process = start(binary, name)
    client = Client()
    try:
        status, _, _ = client.call("POST", "/api/plugins/lan_core/actions/apply_network", {"payload": {
            "lan_id": "home", "bridge": "br-lan", "ports": ["lan0"], "addresses": ["192.168.1.1/24"], "mtu": 1500,
            "wan_egress_interface": "wan0", "protocol": "tcp+udp+icmp", "auto_egress_nat": True, "dhcpv4_enabled": False}})
        if status != 200:
            sys.exit(f"{name}: lan_core apply_network: HTTP {status}")
        time.sleep(2)
        samples = {}
        for path in GET_PATHS:
            times = []
            for _ in range(GETS):
                status, _, took = client.call("GET", path)
                if status != 200:
                    sys.exit(f"{name}: GET {path}: HTTP {status}")
                times.append(took)
            samples["get " + path.split("?")[0]] = times
        writes = []
        for i in range(RULES):
            status, body, took = client.call("POST", "/api/rules", {
                "in_interface": "wan0", "in_ip": "203.0.113.2", "in_port": 20000 + i, "out_interface": "br-lan",
                "out_ip": "192.168.1.50", "out_port": 7777, "protocol": "tcp", "remark": f"rule {i}"})
            if status != 200:
                sys.exit(f"{name}: POST /api/rules: HTTP {status} {body[:200]!r}")
            writes.append(took)
        samples["rule write"] = writes
        samples[f"get /api/rules ({RULES} rules)"] = [client.call("GET", "/api/rules")[2] for _ in range(GETS // 3)]
        for metric, times in samples.items():
            sample(f"AB {round_no} {name} {metric.replace(' ', '_')} median_us={statistics.median(times) * 1e6:.0f} "
                   f"p95_us={sorted(times)[int(len(times) * 0.95) - 1] * 1e6:.0f}")
        sample(f"AB {round_no} {name} pss_mb value={pss_mb(process.pid):.1f}")
    finally:
        process.send_signal(signal.SIGTERM)
        process.wait(60)


def main():
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    for name, binary in BUILDS:
        if not os.path.exists(binary):
            sys.exit(f"no build {name}: {binary}")
        version = sh(binary, "version").splitlines()
        print(f"{name}: {os.path.getsize(binary)} bytes; {next((line.strip() for line in version if 'edition' in line), version[0])}", flush=True)
    print(f"kernel {os.uname().release}; {os.cpu_count()} CPUs; {ROUNDS} rounds, {GETS} requests per GET, {RULES} rules", flush=True)
    network()
    for round_no in range(1, ROUNDS + 1):
        order = BUILDS[round_no % len(BUILDS):] + BUILDS[:round_no % len(BUILDS)]
        for name, binary in order:
            one(round_no, name, binary)
    summary()


def summary():
    rows = {}
    for line in samples_seen:
        f = line.split()
        if len(f) >= 5 and f[0] == "AB":
            for kv in f[4:]:
                key, value = kv.split("=")
                rows.setdefault((f[3], key, f[2]), []).append(float(value))
    names = [name for name, _ in BUILDS]
    for metric, key in sorted({(m, k) for m, k, _ in rows}):
        medians = {name: statistics.median(rows[(metric, key, name)]) for name in names if (metric, key, name) in rows}
        print(f"MEDIAN {metric} {key}: " + "  ".join(f"{name} {value:.1f}" for name, value in medians.items()))
        if len(medians) >= 2 and medians[names[0]]:
            print(f"DELTA {metric} {key}: {names[1]} vs {names[0]} {(medians[names[1]] / medians[names[0]] - 1) * 100:+.1f}%")
    check("every build answered every request", all(len(v) == ROUNDS for v in rows.values()), f"{len(rows)} series of {ROUNDS} rounds")


if __name__ == "__main__":
    main()
    print(f"RESULT pass={passed} fail={failed}")
