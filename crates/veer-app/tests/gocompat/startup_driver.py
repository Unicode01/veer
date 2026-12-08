#!/usr/bin/env python3
"""Go/Rust-neutral driver of startup_existing_install.sh: it talks to a
running Veer daemon over its HTTP API and knows nothing about which
implementation answers.

  startup_driver.py wait-ready URL [SECONDS]
  startup_driver.py populate URL TOKEN ADMIN OUT.json
      creates the installation's objects (rules, a site, a range, an egress
      NAT, a managed network with a reservation, an IPv6 assignment, records
      of the fixture plugin) and records what each create answered
  startup_driver.py snapshot URL TOKEN ADMIN OUT.json
      GETs every read-only route and stores the normalized answers
  startup_driver.py compare WANT.json GOT.json LABEL
      prints the routes whose normalized answers differ; exit 1 if any
  startup_driver.py forward PORT TEXT [SECONDS]
      one TCP round trip through a forwarding rule (an echo backend behind)
  startup_driver.py echo PORT SECONDS
      a TCP echo server on 127.0.0.1:PORT that ends on its own
  startup_driver.py logs LOG OUT.json
      the daemon's startup and shutdown lines in order, normalized
  startup_driver.py compare-logs WANT.json GOT.json LABEL

Normalization (both sides alike, as the API corpus does): RFC 3339 times,
durations and the keys in VOLATILE are masked; Go and Rust binaries hash
differently (binary_hash); counters move between runs. Every masked key is
listed below so a reader can see what the comparison does not check.
"""

import hashlib
import json
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

# Keys whose values change between two runs of the same implementation (the
# Go-vs-Go rollback comparison shows them), or that name the binary.
VOLATILE = {
    "binary_hash",
    "pid",
    "pids",
    "uptime",
    "uptime_seconds",
    "started_at",
    "last_start",
    "last_attempt_at",
    "last_applied_at",
    "last_requested_at",
    "last_started_at",
    "last_completed_at",
    "due_at",
    "generation",
    "attempt_generation",
    "applied_generation",
    "prepared_generation",
    "requested_generation",
    "active_key",
    "duration",
    "duration_ms",
    "elapsed_ms",
    "last_duration",
    "last_duration_ms",
    "program_id",
    "prog_id",
    "map_id",
    "link_id",
    "attach_id",
    "ifindex_generation",
    "boot_id",
    "instance_id",
    "nonce",
    "session",
    "csrf",
    "expires_at",
    "observed_at",
    "checked_at",
    "heartbeat_at",
    "last_seen",
    "last_seen_at",
    "last_event_at",
    "last_error_at",
    "last_success_at",
    "next_retry_at",
    "retry_at",
    "last_reconcile_at",
    "reconciled_at",
    "loaded_at",
    "updated",
    "timestamp",
}

# Event history that differs between two starts of the same Go binary (a
# link event during startup triggers a managed network reload or a kernel
# incremental retry, or not): dropped from these routes' top level.
HISTORY = {
    "/api/kernel/runtime": re.compile(r"retry"),
    "/api/managed-networks/runtime-status": re.compile(r"^last_"),
}

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
DURATION_RE = re.compile(r"\b\d+(\.\d+)?(ns|µs|us|ms|s|m|h)\b(\d+(\.\d+)?(ns|µs|us|ms|s|m|h))*")
LOG_HEADER_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ")

READ_ONLY = [
    "/healthz",
    "/readyz",
    "/api/auth/session",
    "/api/interfaces",
    "/api/host-network",
    "/api/tags",
    "/api/rules",
    "/api/rules/stats",
    "/api/sites",
    "/api/sites/stats",
    "/api/ranges",
    "/api/ranges/stats",
    "/api/egress-nats",
    "/api/egress-nats/stats",
    "/api/stats/current-conns",
    "/api/managed-networks",
    "/api/managed-networks/runtime-status",
    "/api/managed-network-reservations",
    "/api/managed-network-reservation-candidates",
    "/api/ipv6-assignments",
    "/api/workers",
    "/api/kernel/runtime",
    "/api/plugins",
    "/api/plugin-sdk-contract",
    "/api/plugin-admin/status",
    "/api/plugins/native_echo/state",
    "/api/plugins/native_echo/resources/items",
    "/api/plugins/native_echo/resources/items/alpha",
    "/api/plugins/native_echo/resources/vault",
    "/api/plugins/native_echo/resources/vault/cred",
    "/api/plugins/native_echo/logs",
    "/api/plugin-packages/history?plugin_id=native_echo",
    "/api/plugin-packages/provenance",
    "/api/plugin-packages/probations",
    "/api/plugin-packages/probation-groups",
    "/api/plugin-trust",
    "/api/plugin-repositories",
    "/api/plugin-repositories/catalog",
    "/api/plugin-repositories/updates",
    "/api/plugin-repository-policies",
    "/api/plugin-audit",
    "/api/plugin-event-dead-letters",
    "/api/plugin-secrets",
    "/metrics",
    "/",
]


def request(url, method="GET", token="", admin="", body=None, timeout=30):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if admin:
        headers["X-Veer-Plugin-Admin"] = admin
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def volatile_key(key):
    # Timings of the last pass and memory readings, besides the list.
    return key in VOLATILE or key.endswith("_ms") or key.endswith("_ns") or key.endswith("rss_bytes")


def mask(value, key=""):
    if volatile_key(key):
        return "<volatile>"
    if isinstance(value, dict):
        return {k: mask(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value]
    if isinstance(value, str) and TIME_RE.match(value) and (key.startswith("last_") or key.endswith("_check_at")):
        # Times of runtime passes; stored times (records, logs, audit) stay.
        return "<time>"
    return value


def normalize_logs(body):
    # Persisted plugin logs grow by a line per daemon start: compare the
    # distinct lines, not how many.
    if isinstance(body, dict) and isinstance(body.get("logs"), list):
        seen = sorted({json.dumps({k: v for k, v in e.items() if k not in ("sequence", "created_at")}, sort_keys=True) for e in body["logs"]})
        body = dict(body, logs=[json.loads(x) for x in seen])
        if isinstance(body.get("state"), dict):
            body["state"] = {k: ("<count>" if k in ("entries", "total", "next_sequence", "last_sequence") else v) for k, v in body["state"].items()}
    return body


def normalize(route, status, headers, raw):
    ctype = headers.get("Content-Type", "")
    out = {"route": route, "status": status, "content_type": ctype}
    if "json" in ctype:
        try:
            out["body"] = mask(json.loads(raw))
            history = HISTORY.get(route)
            if history and isinstance(out["body"], dict):
                out["body"] = {k: v for k, v in out["body"].items() if not history.search(k)}
            if route.endswith("/logs"):
                out["body"] = normalize_logs(out["body"])
            return out
        except ValueError:
            pass
    if route == "/metrics":
        # Sample values move; names, labels and order are compared.
        out["body"] = [re.sub(r" [-+0-9.eE]+$", " <n>", line) for line in raw.decode(errors="replace").splitlines()]
        return out
    text = raw.decode(errors="replace")
    if len(raw) > 4096:
        out["body_sha256"] = hashlib.sha256(raw).hexdigest()
        out["body_bytes"] = len(raw)
    else:
        out["body"] = DURATION_RE.sub("<dur>", text)
    return out


def cmd_wait_ready(url, seconds="60"):
    deadline = time.time() + float(seconds)
    last = None
    while time.time() < deadline:
        try:
            status, _, body = request(url + "/readyz", timeout=2)
            last = (status, body[:200])
            if status == 200:
                print("ready after", "%.1fs" % (float(seconds) - (deadline - time.time())))
                return 0
        except (urllib.error.URLError, OSError) as err:
            last = str(err)
        time.sleep(0.2)
    print("not ready:", last)
    return 1


def cmd_populate(url, token, admin, out_path):
    created = []

    def post(path, body, auth_admin=False, method="POST", tries=1):
        for _ in range(tries):
            status, _, raw = request(url + path, method, token, admin if auth_admin else "", body)
            if status in (200, 201):
                break
            time.sleep(0.5)
        try:
            answer = json.loads(raw)
        except ValueError:
            answer = raw.decode(errors="replace")
        created.append({"path": path, "status": status, "answer": mask(answer)})
        print(path, status, (raw[:160]).decode(errors="replace").strip())
        return status, answer

    # The rule the forwarding check uses: user-space, loopback to the echo backend.
    post("/api/rules", {"in_ip": "127.0.0.1", "in_port": 19001, "out_ip": "127.0.0.1", "out_port": 19002,
                        "protocol": "tcp", "engine_preference": "userspace", "remark": "startup echo", "tag": "check"})
    post("/api/rules", {"in_interface": "veer-wan0", "in_ip": "192.0.2.10", "in_port": 5353, "out_interface": "veer-br0",
                        "out_ip": "198.51.100.21", "out_source_ip": "198.51.100.1", "out_port": 53, "protocol": "udp", "tag": "dns"})
    post("/api/rules", {"in_ip": "0.0.0.0", "in_port": 8080, "out_ip": "198.51.100.20", "out_port": 80, "remark": "disabled web",
                        "tag": "edge", "enabled": False})
    post("/api/sites", {"domain": "example.com", "backend_ip": "198.51.100.30", "backend_http_port": 8080, "tag": "web"})
    post("/api/ranges", {"in_ip": "0.0.0.0", "start_port": 20000, "end_port": 20010, "out_ip": "198.51.100.40",
                         "protocol": "udp", "remark": "games"})
    post("/api/egress-nats", {"parent_interface": "veer-br0", "child_interface": "*", "out_interface": "veer-wan0"})
    status, network = post("/api/managed-networks", {
        "name": "lab", "bridge_mode": "existing", "bridge": "veer-br0", "uplink_interface": "veer-wan1",
        "ipv4_enabled": True, "ipv4_cidr": "198.51.100.1/24", "ipv4_pool_start": "198.51.100.100",
        "ipv4_pool_end": "198.51.100.200", "ipv4_dns_servers": "1.1.1.1", "remark": "lab network"})
    network_id = network.get("id", 1) if isinstance(network, dict) else 1
    post("/api/managed-network-reservations", {"managed_network_id": network_id, "mac_address": "02:00:00:00:00:0a",
                                               "ipv4_address": "198.51.100.10", "remark": "vm100"})
    post("/api/ipv6-assignments", {"parent_interface": "veer-wan0", "target_interface": "veer-tap0",
                                   "parent_prefix": "2001:db8::/64", "assigned_prefix": "2001:db8::100/128",
                                   "remark": "first", "enabled": True})
    post("/api/plugins/native_echo/state", {"enabled": True}, auth_admin=True, method="PUT", tries=40)
    post("/api/plugins/native_echo/resources/items", {"key": "alpha", "data": {"name": "alpha <&>", "port": 8080}, "enabled": True}, tries=40)
    post("/api/plugins/native_echo/resources/items", {"key": "beta", "data": {"name": "beta"}, "enabled": False}, tries=40)
    post("/api/plugins/native_echo/resources/vault", {"key": "cred", "data": {"user": "admin", "password": "s3cret-value"}}, tries=40)
    with open(out_path, "w") as f:
        json.dump(created, f, indent=1, sort_keys=True)
    bad = [c for c in created if c["status"] not in (200, 201)]
    if bad:
        print("creates that failed:", json.dumps(bad, indent=1))
        return 1
    return 0


def cmd_snapshot(url, token, admin, out_path):
    snap = []
    for route in READ_ONLY:
        status, headers, raw = request(url + route, "GET", token, admin)
        snap.append(normalize(route, status, headers, raw))
    with open(out_path, "w") as f:
        json.dump(snap, f, indent=1, sort_keys=True)
    print("snapshot:", len(snap), "routes,", sum(1 for s in snap if s["status"] == 200), "answered 200")
    return 0


def diff(a, b, path=""):
    """Paths where two JSON values differ."""
    if type(a) is not type(b):
        return [(path or "/", a, b)]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append((path + "/" + k, a.get(k, "<absent>"), b.get(k, "<absent>")))
            else:
                out.extend(diff(a[k], b[k], path + "/" + k))
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [(path + "[len]", len(a), len(b))] + [d for x, y, i in zip(a, b, range(len(a))) for d in diff(x, y, "%s[%d]" % (path, i))]
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in diff(x, y, "%s[%d]" % (path, i))]
    return [] if a == b else [(path or "/", a, b)]


def short(v):
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= 160 else s[:157] + "..."


def cmd_compare(want_path, got_path, label):
    want = json.load(open(want_path))
    got = json.load(open(got_path))
    by_route = {s["route"]: s for s in got}
    differing = 0
    for w in want:
        g = by_route.get(w["route"])
        if g is None:
            print("%s: %s missing" % (label, w["route"]))
            differing += 1
            continue
        d = diff(w, g)
        if d:
            differing += 1
            print("%s: %s differs (%d places)" % (label, w["route"], len(d)))
            for p, x, y in d[:12]:
                print("    %s: want %s got %s" % (p, short(x), short(y)))
    print("%s: %d of %d routes identical" % (label, len(want) - differing, len(want)))
    return 1 if differing else 0


def cmd_forward(port, text, seconds="20"):
    deadline = time.time() + float(seconds)
    last = None
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as s:
                s.sendall(text.encode() + b"\n")
                got = b""
                while not got.endswith(b"\n"):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    got += chunk
                if got.decode().strip() == text:
                    print("forwarded:", text)
                    return 0
                last = got
        except OSError as err:
            last = str(err)
        time.sleep(0.3)
    print("forwarding failed:", last)
    return 1


def cmd_echo(port, seconds):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(port)))
    srv.listen(64)
    srv.settimeout(1)
    deadline = time.time() + float(seconds)

    def serve(conn):
        with conn:
            conn.settimeout(10)
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                return

    while time.time() < deadline:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
    return 0


# The lines whose order is the startup/shutdown contract (run.go, procmgr
# stopAll); the others are kept as a sorted list for information.
ORDERED_PREFIXES = (
    "security warning:",
    "experimental features enabled:",
    "plugin state restore ",
    "startup:",
    "optional kernel module:",
    "binary hash:",
    "web server listening",
    "SECURITY WARNING:",
    "shutting down...",
    "http server shutdown:",
    "shutdown:",
)


def normalize_log_line(line):
    line = LOG_HEADER_RE.sub("", line.rstrip("\n"))
    line = DURATION_RE.sub("<dur>", line)
    line = re.sub(r"\b[0-9a-f]{64}\b", "<sha256>", line)
    line = re.sub(r"pid \d+", "pid <n>", line)
    line = re.sub(r"127\.0\.0\.1:\d{4,5}\b(?!\d)", lambda m: m.group(0) if m.group(0).endswith(":18080") else "127.0.0.1:<port>", line)
    return line


def cmd_logs(log_path, out_path):
    ordered, other = [], []
    for raw in open(log_path, errors="replace"):
        line = normalize_log_line(raw)
        if not line:
            continue
        if line.startswith(ORDERED_PREFIXES):
            ordered.append(line)
        else:
            other.append(re.sub(r"\d+", "<n>", line))
    with open(out_path, "w") as f:
        json.dump({"ordered": ordered, "other": sorted(set(other))}, f, indent=1)
    print("log:", len(ordered), "ordered lines,", len(set(other)), "other distinct lines")
    return 0


def cmd_compare_logs(want_path, got_path, label):
    want = json.load(open(want_path))
    got = json.load(open(got_path))
    status = 0
    if want["ordered"] != got["ordered"]:
        status = 1
        print("%s: startup/shutdown lines differ" % label)
        import difflib
        for line in difflib.unified_diff(want["ordered"], got["ordered"], "want", "got", lineterm="", n=1):
            print("    " + line)
    else:
        print("%s: %d startup/shutdown lines identical, same order" % (label, len(want["ordered"])))
    only_want = sorted(set(want["other"]) - set(got["other"]))
    only_got = sorted(set(got["other"]) - set(want["other"]))
    if only_want or only_got:
        print("%s: other log lines (information): %d only in want, %d only in got" % (label, len(only_want), len(only_got)))
        for line in only_want[:20]:
            print("    - " + line)
        for line in only_got[:20]:
            print("    + " + line)
    return status


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    table = {
        "wait-ready": cmd_wait_ready,
        "populate": cmd_populate,
        "snapshot": cmd_snapshot,
        "compare": cmd_compare,
        "forward": cmd_forward,
        "echo": cmd_echo,
        "logs": cmd_logs,
        "compare-logs": cmd_compare_logs,
    }
    if cmd not in table:
        print(__doc__)
        return 2
    return table[cmd](*args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
