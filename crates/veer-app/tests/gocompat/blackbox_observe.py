#!/usr/bin/env python3
"""Debugging observer for blackbox_run.sh (BLACKBOX_OBSERVER="python3
blackbox_observe.py"), started inside the group's private namespace: every
0.5 s, for each daemon (a process started with --config or -config), it
copies the daemon's stdout log (the tests delete it when they pass), records
/api/egress-nats, and logs every change of the links' TC filters and of
`bpftool net show`. It stops when the stop file exists or after the limit.

usage: blackbox_observe.py <out dir> <stop file> [seconds]
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

out, stop = sys.argv[1], sys.argv[2]
limit = float(sys.argv[3]) if len(sys.argv) > 3 else 900
os.makedirs(out, exist_ok=True)
trace = open(os.path.join(out, "observe.log"), "a")
start = time.time()
last_tc = {}


def daemons():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            argv = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        args = [a.decode(errors="replace") for a in argv if a]
        if not args or "app.test" in args[0] or "python" in args[0]:
            continue
        for i, a in enumerate(args):
            if a in ("--config", "-config") and i + 1 < len(args):
                yield int(pid), args[i + 1]


def api(port, token, path):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            return resp.read().decode(errors="replace")
    except Exception as err:  # noqa: BLE001
        return f"ERR {err}"


while time.time() - start < limit and not os.path.exists(stop):
    ts = time.strftime("%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
    for pid, cfg in daemons():
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            path = cfg if cfg.startswith("/") else os.path.join(cwd, cfg)
            conf = json.load(open(path))
            log = os.readlink(f"/proc/{pid}/fd/1")
            if os.path.isfile(log):
                with open(log, "rb") as src, open(os.path.join(out, f"daemon-{pid}.log"), "wb") as dst:
                    dst.write(src.read())
        except Exception as err:  # noqa: BLE001
            trace.write(f"{ts} pid {pid}: {err}\n")
            continue
        port, token = conf.get("web_port"), conf.get("api_key") or conf.get("web_token", "")
        trace.write(f"{ts} pid {pid} egress-nats {api(port, token, '/api/egress-nats')[:3000]}\n")
    links = sorted(os.listdir("/sys/class/net"))
    for link in links:
        for hook in ("ingress", "egress"):
            res = subprocess.run(["tc", "filter", "show", "dev", link, hook], capture_output=True, text=True)
            text = " | ".join(line.strip() for line in res.stdout.splitlines() if "bpf" in line or "tcx" in line)
            key = (link, hook)
            if last_tc.get(key) != text:
                trace.write(f"{ts} tc {link} {hook}: {text or '-'}\n")
                last_tc[key] = text
    res = subprocess.run(["bpftool", "net", "show"], capture_output=True, text=True)
    if last_tc.get("net") != res.stdout:
        trace.write(f"{ts} bpftool net:\n{res.stdout}\n")
        last_tc["net"] = res.stdout
    trace.flush()
    time.sleep(0.5)
