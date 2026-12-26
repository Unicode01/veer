#!/usr/bin/env python3
"""A build without the network API (docs/EDITIONS.md, build-edition.sh
--no-net-api) on a test machine: it listens on no TCP port, answers on
api.sock, refuses sign-in and the panel's certificate with the reason, and
the veer commands work. Runs as root inside netns_wrap.sh; "run.sh local"
starts it.

environment: EDITION_LOCAL (default veer-local next to this file) and,
for the sizes, EDITION_VEER (veer, the same edition with the network API).
Every check prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VEER = os.environ.get("EDITION_LOCAL", HERE + "/veer-local")
WITH_NET_API = os.environ.get("EDITION_VEER", HERE + "/veer")
W = os.environ.get("TMPDIR", "/dev/shm") + "/localonly"
PORT = 18186
TOKEN = "local-only-box-token-0123456789abcdef"
NO_NET_API = "this build of veer has no network API"
passed = failed = 0


def check(what, got, want):
    global passed, failed
    if got == want:
        passed += 1
        print(f"PASS {what}: {got}", flush=True)
    else:
        failed += 1
        print(f"FAIL {what}: got {got}, want {want}", flush=True)


def call(method, path, body=None):
    """HTTP/1.1 over the local socket: (status, body)."""
    data = b"" if body is None else json.dumps(body).encode()
    request = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30)
        s.connect(W + "/api.sock")
        s.sendall(request)
        raw = b""
        while chunk := s.recv(65536):
            raw += chunk
    head, _, rest = raw.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        body = b""
        while True:
            size, _, rest = rest.partition(b"\r\n")
            n = int(size.split(b";")[0], 16)
            if n == 0:
                break
            body, rest = body + rest[:n], rest[n + 2:]
        rest = body
    return int(head.split()[1]), rest.decode(errors="replace")


def cli(*words):
    done = subprocess.run([VEER, *words, "--install-dir", W], cwd="/", capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


def tcp_listeners(pid):
    """The TCP sockets the process listens on (ss -ltnp)."""
    out = subprocess.run(["ss", "-ltnpH"], capture_output=True, text=True).stdout
    return [line.split()[3] for line in out.splitlines() if f"pid={pid}," in line]


def pss_mb(pid):
    for line in open(f"/proc/{pid}/smaps_rollup"):
        if line.startswith("Pss:"):
            return round(int(line.split()[1]) / 1024, 1)
    return 0.0


def main():
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    version = subprocess.run([VEER, "version"], capture_output=True, text=True).stdout
    edition = next((line.strip() for line in version.splitlines() if "edition" in line), "")
    print("     " + edition)
    check("version says it", "no network API" in edition, True)
    sizes = {name: os.path.getsize(path) for name, path in (("without", VEER), ("with", WITH_NET_API)) if os.path.exists(path)}
    print(f"     file sizes: {sizes}")
    with open(W + "/config.json", "w") as f:
        json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "web_tls": True, "api_key": TOKEN}, f)
    log = open(W + "/veer.log", "a")
    daemon = subprocess.Popen([VEER, "--config", "config.json"], cwd=W, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 60
        while time.time() < end and daemon.poll() is None:
            try:
                if call("GET", "/api/plugins")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            print(open(W + "/veer.log", errors="replace").read()[-3000:])
            sys.exit("the daemon did not come up on api.sock")
        time.sleep(1)
        check("no TCP listener", tcp_listeners(daemon.pid), [])
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=2).close()
            refused = False
        except OSError:
            refused = True
        check(f"web_port {PORT} is closed", refused, True)
        check("no certificate and no session key were made", sorted(set(os.listdir(W)) & {"tls", "auth"}), [])
        text = open(W + "/veer.log", errors="replace").read()
        check("the log says it", NO_NET_API in text and "web_bind, web_port and web_tls are not used" in text, True)
        plugins = json.loads(call("GET", "/api/plugins")[1])
        check("the linked plugins run", sorted(p["id"] for p in plugins["plugins"] if p["id"] != "veer_core" and p["status"] == "active"), ["lan_core", "pppoe_client", "wan_core"])
        check("the routes answer on the socket", call("GET", "/api/rules")[0], 200)
        for method, path in (("GET", "/api/auth/session"), ("POST", "/api/auth/login"), ("POST", "/api/auth/logout"), ("GET", "/api/settings/certificate"), ("POST", "/api/settings/certificate/self-signed")):
            status, body = call(method, path, {} if method == "POST" else None)
            check(f"{method} {path} says why not", (status, NO_NET_API in body), (501, True))
        code, out = cli("api", "/api/rules")
        check("veer api works", code, 0)
        code, out = cli("api", "/readyz")
        check("veer api /readyz answers", code, 0)
        code, out = cli("plugin", "list")
        check("veer plugin list names wan_core", (code, "wan_core" in out), (0, True))
        code, out = cli("tls", "fingerprint")
        check("veer tls says why not", (code, NO_NET_API in out), (1, True))
        print(f"     PSS {pss_mb(daemon.pid)} MB")
    finally:
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(60)
    panics = open(W + "/veer.log", errors="replace").read().count("panicked at")
    check("no panic in the log", panics, 0)


if __name__ == "__main__":
    main()
    print(f"RESULT pass={passed} fail={failed}")
