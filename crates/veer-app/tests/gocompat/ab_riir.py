#!/usr/bin/env python3
"""Go baseline vs Rust release on one workload (phase 5, docs/riir/phase5.md
§5a). Box side, root, inside the root test wrapper (netns_wrap.sh): each
`prepare` and `run` gets a private network and mount namespace, and refuses
to start in the host's. ab_riir_box.sh drives it; it grew out of
.tmp/native/ab_plugins.py (the goja vs native plugin A/B).

  ab_riir.py prepare            build the install every run starts from
  ab_riir.py run VERSION ROUND  one measured run of $AB_DIR/bin/VERSION/veer
  ab_riir.py summary            medians, Go's spread and the §3 verdicts
  ab_riir.py handover FROM TO   5b: hot restart FROM -> TO with live traffic
  ab_riir.py handover-summary   5b: the hand-overs against the go -> go one
  ab_riir.py rehearsal          5b: release upgrade v0.4.2 -> candidate ->
                                v0.4.2 with bootstrap.sh/deploy.sh
  ab_riir.py apidump VERSION TAG
                                5e: the raw answers of every read-only API
                                route and CLI command on the 5a workload
                                (ab_apicompare.py compares them), and the
                                WebUI hold for ab_webui_smoke.cjs
  ab_riir.py kit ...            traffic helpers (echo, stream, probe, udp,
                                udpecho), run in the peer namespaces
  ab_riir.py shim-systemctl ... the rehearsal's systemctl (see below)

Layout ($AB_DIR, default /var/tmp/veer-ab): bin/<version>/veer (the release
binaries), plugins/ (the bundle), sing-box/sing-box (optional), install.tgz
and keys.json (from prepare), run/ (one run's scratch: install/, state, tmp,
the daemon's log), results/ (one JSON per run, the daemon logs, state
snapshots, summary.md and summary.json).

Topology. The wrapper's namespace is the router: links `wan` (192.0.2.1/24,
default via 192.0.2.2) and `lanport` (a lan_core bridge port). Named
namespaces inside the wrapper: `abl` (a LAN client, 192.168.10.20) and `abx`
(the outside: 192.0.2.2, 203.0.113.1 with an HTTP server for the VPN health
checks, one WireGuard peer per exit).

The daemon runs as a transient systemd service (Delegate=yes and
KillMode=process like the deployed unit; its own cgroup) whose command is
`nsenter --target <this process> --net --mount`: it lives in the wrapper's
network namespace and sees the wrapper's sysfs, cgroup2 and private bpffs
(--wdns, not --wd: --wd opens the directory before entering, the daemon's cwd
is then a host-namespace mount and getcwd() fails with ENOENT).
config.json follows PVE's plugin and kernel settings (web over HTTP on
127.0.0.1:18080, token realm, directory plugins unsigned).

The workload (prepare configures it once with $AB_PREPARE_VERSION, default
go; every run copies the resulting config.json, forward.db and plugin dirs
fresh): firewall, wan_core, lan_core and vpn_core active; lan_core network
`lan` (bridge brlan on lanport, 192.168.10.1/24, auto egress NAT out of wan);
vpn_core with $AB_EXITS WireGuard exits (health checks every 30 s through
each exit) and, when $AB_SINGBOX names a sing-box binary, one sing-box exit
(a direct outbound) whose core runs under a process keeper; port forwards
wan:7080, 7081, 5201 and a spare 7090 -> 192.168.10.20; the firewall on wan
dropping TCP 7081. Live traffic: one long TCP stream through the 7080
forward and one through the egress NAT for the whole run, plus iperf3
through both during the load phase.

A run, per version (all times from this process):
  cold start   systemd-run -> /readyz 200, -> all four plugins active
  converge     until handshakes, health, forward, firewall drop and NAT
               all check out by themselves ($AB_SELF_CONVERGE s); if not,
               the workload's apply actions once and wait again
  idle         $AB_SETTLE s settle, then $AB_IDLE s: CPU of the service
               cgroup, per role (daemon, worker, keeper, managed) from
               /proc ticks, per sub-cgroup, and the daemon's busiest threads
  memory idle  Rss, Pss, Pss_Anon, Anonymous (smaps_rollup), VmHWM, threads
               and fds, per role
  load         iperf3 through the forward and the NAT while: API latency
               ($AB_API_N GETs each of /api/kernel/runtime, /api/plugins,
               /api/rules, /api/egress-nats on a keep-alive connection),
               plugin action latency, reconcile time ($AB_RECONCILE_N
               toggles of the spare rule: until the tc engine's
               last_reconcile_at moves, and its reported last_reconcile_ms);
               memory sampled each second (maximum = memory under load)
  flaps        $AB_FLAPS WAN link flaps (down 1 s, up, 9 s): CPU beyond the
               idle rate per flap, then the exits' recovery
  stop         systemctl stop; anything left in the cgroup is reported and
               killed; error lines of the daemon log counted

5b, `handover FROM TO` (docs/riir/phase5.md §7), on a fresh copy of the
prepared install: FROM starts and converges as in a run; live traffic
starts (the long TCP streams through the 7080 forward and the egress NAT,
and a UDP stream through the NAT, one datagram every 10 ms, recording the
longest gap between echoes); after $AB_HO_SETTLE s a state snapshot
(ab_state.py, with the plugins' configuration records). Then the hot
restart as deploy.sh does it on a host: `veer hot-restart check` of TO
(what bootstrap.sh prints), TO installed over the binary (`install -m 755`),
the marker set, `systemctl restart` of the unit (KillMode=process keeps the
keeper and its sing-box), /readyz, the marker removed. Convergence, after
$AB_HO_AFTER s a second snapshot, after $AB_HO_COUNT s (and one dropped
probe to 7081) a third: the first two are diffed, the last two show the
rule, NAT and firewall counters still counting. Recorded: the streams'
longest gaps and errors (a reset ends a stream), stop and readyz times,
the daemon log split into FROM's run, the hand-over and TO's run (errors,
panics, the hot restart lines: adopted maps and processes, or a fall back to
a cold restart), the processes kept or replaced per role, the runtime state
and bpffs pins left over. handover-summary compares each hand-over with go
-> go (the reference).

5b, `rehearsal`: the release upgrade method (docs/riir/phase5.md §7) inside
the wrapper. The wrapper's mount namespace gets private tmpfs over /opt
(the install, /opt/veer), /etc/systemd/system, /etc/sysctl.d,
/usr/local/bin and /tmp (deploy.sh writes the unit, the sysctl file, the
CLI link and /opt/forward there; /tmp stands for the unit's PrivateTmp),
so nothing reaches the host's files. `systemctl` on the deploy's PATH is a
shim (shim-systemctl): the unit `veer` deploy.sh writes becomes the
transient unit $AB_SHIM_UNIT with the unit file's Environment (except
VEER_HOST_MOUNT_NAMESPACE, which names the wrapper's mount namespace
instead of PID 1's), Delegate, KillMode, UMask, Restart, limits and
ExecStart, run through nsenter into the wrapper's namespaces as in a run;
ExecStartPre runs inside the wrapper; start, stop, restart, is-active and
is-failed go to the transient unit, enable/disable/daemon-reload are
recorded only. Not reproduced: the unit's sandboxing (ProtectSystem,
ReadWritePaths, capabilities), which nsenter's namespaces replace.
Steps: v0.4.2's own bootstrap.sh installs v0.4.2 in release mode from a
file:// mirror (VEER_INSTALL_PLUGINS=1), the harness sets the 5a plugin and
kernel settings, adds vpn_core, restarts once (setup), enables the
plugins and configures the 5a workload; live traffic as in a hand-over;
then the candidate's bootstrap.sh upgrades to the Rust release package and
rolls back to v0.4.2 (VEER_VERSION=v0.4.2), each time in release mode
from a file:// mirror. Each step is checked with snapshots, the daemon log,
the bootstrap/deploy output and the streams.

5e, `apidump VERSION TAG` (docs/riir/phase5.md §9), on a fresh copy of the
prepared install: VERSION starts and converges as in a run, $AB_DUMP_SETTLE
s later every read-only route the WebUI and the CLI use is requested once
with the same authentication (the token and the plugin admin header; some
also without), the plugin routes taken from the catalog: state, logs,
package history, each resource list and record, the UI assets, and every
runtime_query action with the payloads the plugin pages send. Raw status,
headers and body go to results/apidump-VERSION-TAG.json. Then the CLI
commands deploy.sh, bootstrap.sh and the docs use, with the daemon running,
the WebUI hold (offer_webui), the same commands with the daemon stopped, and
the static ones (version, help, every -h, usage errors, plugin lint/test on
the installed plugins): results/clidump-VERSION-TAG.json.
"""
import ctypes
import gzip
import hashlib
import http.client
import json
import math
import os
import re
import select
import shlex
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

AB = os.environ.get("AB_DIR", "/var/tmp/veer-ab")
RUN = AB + "/run"
RESULTS = AB + "/results"
INSTALL = RUN + "/install"
EXITS = int(os.environ.get("AB_EXITS", "4"))
IDLE = int(os.environ.get("AB_IDLE", "600"))
SETTLE = int(os.environ.get("AB_SETTLE", "60"))
FLAPS = int(os.environ.get("AB_FLAPS", "20"))
API_N = int(os.environ.get("AB_API_N", "200"))
ACTION_N = int(os.environ.get("AB_ACTION_N", "50"))
APPLY_N = int(os.environ.get("AB_APPLY_N", "20"))
RECONCILE_N = int(os.environ.get("AB_RECONCILE_N", "20"))
SELF_CONVERGE = int(os.environ.get("AB_SELF_CONVERGE", "90"))
LOAD_RATE = os.environ.get("AB_LOAD_RATE", "100M")
SINGBOX = os.environ.get("AB_SINGBOX", "")
PREPARE_VERSION = os.environ.get("AB_PREPARE_VERSION", "go")
HO_SETTLE = int(os.environ.get("AB_HO_SETTLE", "20"))
HO_AFTER = int(os.environ.get("AB_HO_AFTER", "20"))
HO_COUNT = int(os.environ.get("AB_HO_COUNT", "15"))
UDP_PORT = 9002
# The plugins' configuration records a snapshot of 5b keeps (ab_state.py --resources).
RESOURCE_KINDS = {"firewall": ["policies", "sets", "settings", "snapshots", "hook_bindings"],
                  "lan_core": ["profiles", "egress_nat_plans", "dhcpv4_plans", "ipv6_assignment_plans"],
                  "wan_core": ["profiles", "sessions"], "vpn_core": ["profiles", "hook_bindings"]}
PORT = 18080
TOKEN = "ab-riir-web-token-0123456789abcdef0123"
ADMIN = "ab-riir-plugin-admin-0123456789abcdef"
PLUGINS = ("firewall", "wan_core", "lan_core", "vpn_core")
BPF_STATE = "/sys/fs/bpf/veer-ab"
CLK = os.sysconf("SC_CLK_TCK")
SELF = os.path.abspath(__file__)
# Extra environment for the daemon's unit (KEY=VALUE, space separated):
# experiments only, e.g. allocator options.
DAEMON_ENV = os.environ.get("AB_DAEMON_ENV", "").split()
LAN_PROFILE = {"lan_id": "lan", "bridge": "brlan", "ports": ["lanport"], "addresses": ["192.168.10.1/24"], "mtu": 1500,
               "wan_egress_interface": "wan", "protocol": "tcp+udp+icmp", "auto_egress_nat": True,
               "dhcpv4_enabled": False}
FORWARDS = (7080, 7081, 5201, 7090)  # 7090: the spare rule the reconcile measure toggles
SPARE = 7090
API_PATHS = ("/api/kernel/runtime", "/api/plugins", "/api/rules", "/api/egress-nats")
CONFIG = {
    "web_bind": "127.0.0.1", "web_port": PORT, "web_tls": False, "web_token": TOKEN, "plugin_admin_token": ADMIN,
    "web_auth_realms": ["token"], "web_ui_enabled": True,
    "plugins_dir": "plugins", "plugins_enabled": True, "plugins_dataplane_enabled": True,
    "plugins_isolation": True, "plugins_min_sandbox_level": "full",
    "plugins_require_signed_packages": False, "plugins_remote_install_enabled": False,
    "default_engine": "auto", "kernel_engine_order": ["tc", "xdp"], "xdp_generic": True, "kernel_tc_flow_cache": True,
    "experimental_features": {"bridge_xdp": False, "kernel_traffic_stats": True},
}

libc = ctypes.CDLL("libc.so.6", use_errno=True)


def log(*parts):
    print(time.strftime("%H:%M:%S ") + " ".join(str(p) for p in parts), flush=True)


def sh(*args, check=True, stdin=None, timeout=120, env=None):
    result = subprocess.run(list(args), input=stdin, capture_output=True, text=True, timeout=timeout, env=env)
    if check and result.returncode != 0:
        raise RuntimeError("%s: %s" % (" ".join(args), (result.stderr or result.stdout).strip()[:600]))
    return result.stdout.strip()


def ns(name, *args, **kw):
    return sh("ip", "netns", "exec", name, *args, **kw)


def ns_inode(kind, pid="self"):
    return os.stat("/proc/%s/ns/%s" % (pid, kind)).st_ino


def refuse_host_namespace():
    for kind in ("net", "mnt"):
        if ns_inode(kind) == ns_inode(kind, 1):
            raise SystemExit("refusing to run: this process shares PID 1's %s namespace (run it inside netns_wrap.sh)" % kind)


def percentiles(samples):
    if not samples:
        return {}
    s = sorted(samples)
    rank = lambda q: s[max(0, int(math.ceil(q * len(s))) - 1)]  # noqa: E731 (nearest rank)
    return {"n": len(s), "p50_ms": round(statistics.median(s) * 1000, 2), "p95_ms": round(rank(0.95) * 1000, 2),
            "max_ms": round(s[-1] * 1000, 2)}


# --- traffic kit (runs in the peer namespaces) ------------------------------

def kit_pump(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


def kit_echo(host, port, peers):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    while True:
        conn, addr = server.accept()
        with open(peers, "a") as f:
            f.write(addr[0] + "\n")
        threading.Thread(target=kit_pump, args=(conn,), daemon=True).start()


def kit_write(path, status):
    with open(path + ".tmp", "w") as f:
        json.dump(status, f)
    os.replace(path + ".tmp", path)


def note_gap(status, gap_ms, now):
    """A gap between two echoes: the longest (max_gap_at: when it ended),
    those over 1 s, and every one from 150 ms as [end time, ms] (at most
    100), so a hand-over's gap can be found by its time."""
    if gap_ms > status["max_gap_ms"]:
        status["max_gap_ms"], status["max_gap_at"] = gap_ms, round(now, 3)
    if gap_ms > 1000:
        status["gaps_over_1s"] += 1
    if gap_ms >= 150 and len(status["long_gaps"]) < 100:
        status["long_gaps"].append([round(now, 3), gap_ms])


def kit_stream(host, port, out, stop):
    """One connection, an 8-byte sequence number every 20 ms, echoed back
    (gaps: note_gap)."""
    status = {"seq": 0, "max_gap_ms": 0, "max_gap_at": None, "gaps_over_1s": 0, "long_gaps": [], "ok": True,
              "started": round(time.time(), 3)}
    try:
        conn = socket.create_connection((host, int(port)), timeout=5)
        conn.settimeout(60)
        last = written = time.time()
        seq = 0
        while not os.path.exists(stop):
            seq += 1
            conn.sendall(struct.pack("!Q", seq))
            buf = b""
            while len(buf) < 8:
                data = conn.recv(8 - len(buf))
                if not data:
                    raise ConnectionError("peer closed the connection")
                buf += data
            if struct.unpack("!Q", buf)[0] != seq:
                raise ValueError("echo out of order at %d" % seq)
            now = time.time()
            note_gap(status, round((now - last) * 1000, 1), now)
            last, status["seq"] = now, seq
            if now - written >= 1:
                status["t"] = round(now, 3)
                kit_write(out, status)
                written = now
            time.sleep(0.02)
        conn.close()
    except Exception as err:  # noqa: BLE001 - reported
        status["ok"] = False
        status["error"] = "%s: %s" % (type(err).__name__, err)
    status["t"] = round(time.time(), 3)
    kit_write(out, status)


def kit_udp(host, port, out, stop, interval="0.01"):
    """A datagram (sequence, send time) every `interval` s to an echo server,
    from one socket (one NAT mapping): the gaps between two echoes received
    (note_gap), losses, the largest round trip. Send errors (an ICMP
    unreachable) are counted, not fatal."""
    interval = float(interval)
    status = {"sent": 0, "received": 0, "lost": 0, "max_gap_ms": 0, "max_gap_at": None, "gaps_over_1s": 0,
              "long_gaps": [], "max_rtt_ms": 0, "errors": 0, "ok": True, "started": round(time.time(), 3)}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def drain():
        nonlocal last_rx
        while True:
            try:
                data = sock.recv(64)
            except BlockingIOError:
                return
            except OSError:
                status["errors"] += 1
                return
            if len(data) < 16:
                continue
            _seq, sent_at = struct.unpack("!Qd", data[:16])
            now = time.time()
            status["received"] += 1
            status["max_rtt_ms"] = max(status["max_rtt_ms"], round((now - sent_at) * 1000, 1))
            if last_rx is not None:
                note_gap(status, round((now - last_rx) * 1000, 1), now)
            last_rx = now

    last_rx = None
    try:
        sock.connect((host, int(port)))
        sock.setblocking(False)
        next_send = written = checked = time.time()
        seq = 0
        while True:
            now = time.time()
            if now - checked >= 0.2:
                checked = now
                if os.path.exists(stop):
                    break
            if now >= next_send:
                seq += 1
                try:
                    sock.send(struct.pack("!Qd", seq, now))
                except OSError:
                    status["errors"] += 1
                status["sent"] = seq
                next_send += interval
                if next_send < now:
                    next_send = now + interval
            readable, _, _ = select.select([sock], [], [], max(0.0, min(next_send - time.time(), 0.2)))
            if readable:
                drain()
            if now - written >= 1:
                status["lost"] = status["sent"] - status["received"]
                status["t"] = round(now, 3)
                kit_write(out, status)
                written = now
        deadline = time.time() + 0.5
        while time.time() < deadline:
            if select.select([sock], [], [], 0.1)[0]:
                drain()
    except Exception as err:  # noqa: BLE001 - reported
        status["ok"] = False
        status["error"] = "%s: %s" % (type(err).__name__, err)
    status["lost"] = status["sent"] - status["received"]
    status["t"] = round(time.time(), 3)
    kit_write(out, status)


def kit_udpecho(host, port, peers):
    """Echoes every datagram; each new source address:port goes to `peers`
    (a NAT that keeps its mapping shows one)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, int(port)))
    seen = set()
    while True:
        data, addr = sock.recvfrom(2048)
        try:
            sock.sendto(data, addr)
        except OSError:
            pass
        key = "%s:%d" % addr
        if key not in seen:
            seen.add(key)
            with open(peers, "a") as f:
                f.write("%s %.3f\n" % (key, time.time()))


def kit_http_one(conn, addr, out, lock):
    try:
        conn.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        head = data.split(b"\r\n\r\n")[0].decode(errors="replace")
        conn.sendall(b"HTTP/1.0 200 OK\r\nServer: ab-httpd\r\nContent-Type: text/html\r\nContent-Length: 3\r\n\r\nok\n")
        with lock, open(out, "a") as f:
            f.write(json.dumps({"t": round(time.time(), 3), "peer": addr[0], "head": head}) + "\n")
    except OSError:
        pass
    finally:
        conn.close()


def kit_httpd(host, port, out):
    """5e: the health checks' HTTP server (200 "ok"), logging each
    request's head as it arrived (one JSON line per request)."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    lock = threading.Lock()
    while True:
        conn, addr = server.accept()
        threading.Thread(target=kit_http_one, args=(conn, addr, out, lock), daemon=True).start()


def kit_probe(host, port, timeout):
    start = time.time()
    try:
        conn = socket.create_connection((host, int(port)), timeout=float(timeout))
        conn.settimeout(float(timeout))
        conn.sendall(b"probe")
        ok = conn.recv(16) == b"probe"
        conn.close()
        print(json.dumps({"ok": ok, "ms": round((time.time() - start) * 1000, 1)}))
    except Exception as err:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(err).__name__, err)}))


# --- HTTP API (keep-alive) ----------------------------------------------------

class Api:
    def __init__(self):
        self.conn = None

    def _connect(self, timeout):
        self.conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)

    def call(self, method, path, payload=None, timeout=60, admin=True):
        headers = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}
        if admin:
            headers["X-Veer-Plugin-Admin"] = ADMIN
        body = None if payload is None else json.dumps(payload)
        for attempt in (1, 2):
            if self.conn is None:
                self._connect(timeout)
            self.conn.timeout = timeout
            try:
                self.conn.request(method, path, body, headers)
                response = self.conn.getresponse()
                data = response.read()
                if response.getheader("Connection", "").lower() == "close":
                    self.close()
                try:
                    return response.status, json.loads(data) if data else None
                except ValueError:
                    return response.status, data.decode(errors="replace")[:600]
            except (http.client.HTTPException, ConnectionError, BrokenPipeError) as err:
                self.close()
                if attempt == 2:
                    return 0, str(err)
            except OSError as err:
                self.close()
                return 0, str(err)
        return 0, "unreachable"

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def action(self, plugin, name, payload=None, check=True, timeout=120):
        code, body = self.call("POST", "/api/plugins/%s/actions/%s" % (plugin, name), {"payload": payload or {}},
                               timeout=timeout)
        if check and not 200 <= code < 300:
            raise RuntimeError("%s.%s: HTTP %s %s" % (plugin, name, code, str(body)[:400]))
        return body


API = Api()


def quick(method, path, payload=None, timeout=5):
    """One request on its own connection (start-up polling)."""
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    try:
        conn.request(method, path, None if payload is None else json.dumps(payload),
                     {"Authorization": "Bearer " + TOKEN, "X-Veer-Plugin-Admin": ADMIN})
        response = conn.getresponse()
        data = response.read()
        try:
            return response.status, json.loads(data) if data else None
        except ValueError:
            return response.status, data.decode(errors="replace")[:300]
    except OSError as err:
        return 0, str(err)
    finally:
        conn.close()


# --- topology ---------------------------------------------------------------

class Topology:
    def __init__(self, keys, http_log=None):
        self.keys = keys
        self.procs = []
        self.http_log = http_log  # 5e: kit httpd (request heads logged) instead of http.server

    def up(self):
        self.down()
        for name in ("abl", "abx"):
            sh("ip", "netns", "add", name)
            ns(name, "ip", "link", "set", "lo", "up")
        sh("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2")
        ns("abx", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2")
        sh("ip", "link", "add", "lanport", "type", "veth", "peer", "name", "client0", "netns", "abl")
        sh("ip", "link", "set", "lanport", "up")
        ns("abl", "ip", "address", "add", "192.168.10.20/24", "dev", "client0")
        ns("abl", "ip", "link", "set", "client0", "up")
        ns("abl", "ip", "route", "add", "default", "via", "192.168.10.1")
        sh("ip", "link", "add", "wan", "type", "veth", "peer", "name", "outside", "netns", "abx")
        sh("ip", "address", "add", "192.0.2.1/24", "dev", "wan")
        sh("ip", "link", "set", "wan", "up")
        sh("ip", "route", "replace", "default", "via", "192.0.2.2")
        ns("abx", "ip", "address", "add", "192.0.2.2/24", "dev", "outside")
        ns("abx", "ip", "link", "set", "outside", "up")
        ns("abx", "ip", "address", "add", "203.0.113.1/32", "dev", "lo")
        for i, item in enumerate(self.keys, 1):
            dev = "wgp%d" % i
            ns("abx", "ip", "link", "add", dev, "type", "wireguard")
            ns("abx", "wg", "setconf", dev, "/dev/stdin", stdin=(
                "[Interface]\nPrivateKey = %s\nListenPort = %d\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.%d.1/32\n"
                % (item["remote_private"], 51840 + i, item["local_public"], i)))
            ns("abx", "ip", "address", "add", "10.77.%d.2/32" % i, "dev", dev)
            ns("abx", "ip", "link", "set", dev, "up")
            ns("abx", "ip", "route", "add", "10.77.%d.1/32" % i, "dev", dev)
        os.makedirs(RUN + "/www", exist_ok=True)
        with open(RUN + "/www/index.html", "w") as f:
            f.write("ok\n")
        if self.http_log:
            self.spawn("abx", ["python3", "-I", SELF, "kit", "httpd", "0.0.0.0", "8080", self.http_log])
        else:
            self.spawn("abx", ["python3", "-I", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", RUN + "/www"])
        self.spawn("abx", ["python3", "-I", SELF, "kit", "echo", "0.0.0.0", "9001", RUN + "/peers-9001"])
        for port in (7080, 7081, 7090):
            self.spawn("abl", ["python3", "-I", SELF, "kit", "echo", "0.0.0.0", str(port), RUN + "/peers-%d" % port])
        self.spawn("abl", ["iperf3", "-s", "-p", "5201"])
        self.spawn("abx", ["iperf3", "-s", "-p", "5202"])
        time.sleep(1)

    def udp_server(self):
        """5b: the UDP echo server outside, for the stream through the NAT."""
        self.spawn("abx", ["python3", "-I", SELF, "kit", "udpecho", "0.0.0.0", str(UDP_PORT), RUN + "/peers-udp"])

    def spawn(self, netns, args, out=None):
        env = dict(os.environ, TMPDIR=RUN + "/tmp")
        os.makedirs(RUN + "/tmp", exist_ok=True)
        proc = subprocess.Popen(["ip", "netns", "exec", netns] + args, env=env, stdin=subprocess.DEVNULL,
                                stdout=out or subprocess.DEVNULL, stderr=subprocess.STDOUT if out else subprocess.DEVNULL)
        self.procs.append(proc)
        return proc

    def down(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        self.procs = []
        for name in ("abl", "abx"):
            for pid in sh("ip", "netns", "pids", name, check=False).split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except (OSError, ValueError):
                    pass
            sh("ip", "netns", "del", name, check=False)
        for link in ("wan", "lanport", "brlan"):
            sh("ip", "link", "del", link, check=False)

    def handshakes(self):
        out = ns("abx", "wg", "show", "all", "latest-handshakes", check=False)
        now = time.time()
        return sum(1 for line in out.splitlines() if line.split() and int(line.split()[-1]) > now - 180)

    def probe(self, netns, host, port, timeout=2):
        try:
            return json.loads(ns(netns, "python3", "-I", SELF, "kit", "probe", host, str(port), str(timeout), timeout=30))
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as err:
            return {"ok": False, "error": str(err)[:200]}

    def flap(self):
        sh("ip", "link", "set", "wan", "down")
        time.sleep(1)
        sh("ip", "link", "set", "wan", "up")
        # The kernel drops the hand-made default route with the link.
        sh("ip", "route", "replace", "default", "via", "192.0.2.2", check=False)


def wg_keys():
    keys = []
    for _ in range(EXITS):
        item = {}
        for side in ("local", "remote"):
            private = sh("wg", "genkey")
            item[side + "_private"] = private
            item[side + "_public"] = sh("wg", "pubkey", stdin=private + "\n")
        keys.append(item)
    return keys


def exit_keys():
    return ["wg%d" % i for i in range(1, EXITS + 1)] + (["sb"] if SINGBOX else [])


# --- the daemon's service ---------------------------------------------------

def read_stat(path):
    with open(path) as f:
        stat = f.read()
    return stat[stat.index("(") + 1:stat.rindex(")")], stat[stat.rindex(")") + 2:].split()


def argv_of(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return []


def role_of(pid, main, args):
    first = os.path.basename(args[0]) if args else ""
    if pid == main:
        return "daemon"
    if "veer-plugin-worker" in first:
        return "worker"
    if first == "veer-process-keeper":
        return "keeper"
    if first in ("sing-box", "mihomo"):
        return "managed"
    return "other"


ROLES = ("daemon", "worker", "keeper", "managed", "other")
MEM_KEYS = ("Rss", "Pss", "Pss_Anon", "Anonymous")


class Service:
    def __init__(self, version, tag):
        self.version = version
        self.unit = "veer-ab-%s-%s" % (version, tag)
        self.cgroup = None
        self.main = 0
        self.known = {}

    def start(self, log_path):
        os.makedirs(RUN + "/state", exist_ok=True)
        os.makedirs(RUN + "/tmp", exist_ok=True)
        sh("systemd-run", "--unit=" + self.unit, "--collect", "--quiet",
           "-p", "Delegate=yes", "-p", "KillMode=process", "-p", "UMask=0077", "-p", "TimeoutStopSec=60",
           "-p", "StandardOutput=append:" + log_path, "-p", "StandardError=append:" + log_path,
           "--setenv=VEER_BPF_STATE_DIR=" + BPF_STATE, "--setenv=VEER_RUNTIME_STATE_DIR=%s/state" % RUN,
           "--setenv=VEER_HOT_RESTART_MARKER=%s/hot-restart.marker" % RUN, "--setenv=TMPDIR=%s/tmp" % RUN,
           *["--setenv=" + kv for kv in DAEMON_ENV],
           "nsenter", "--target=%d" % os.getpid(), "--net", "--mount", "--wdns=" + INSTALL, "--",
           INSTALL + "/veer", "--config", INSTALL + "/config.json")
        group = sh("systemctl", "show", "-p", "ControlGroup", "--value", self.unit)
        self.cgroup = "/sys/fs/cgroup" + group if group else None

    def main_pid(self):
        self.main = int(sh("systemctl", "show", "-p", "MainPID", "--value", self.unit, check=False) or 0)
        return self.main

    def restart(self):
        """deploy.sh's `systemctl restart veer`: KillMode=process stops the
        main process only; its children stay in the cgroup."""
        sh("systemctl", "restart", self.unit, timeout=300)
        self.main = 0

    def attach(self):
        """A unit someone else started (the rehearsal's systemctl shim)."""
        group = sh("systemctl", "show", "-p", "ControlGroup", "--value", self.unit, check=False)
        self.cgroup = "/sys/fs/cgroup" + group if group else None
        self.main_pid()

    def active(self):
        return sh("systemctl", "is-active", self.unit, check=False) in ("active", "activating", "reloading")

    def pids(self):
        found = []
        if self.cgroup and os.path.isdir(self.cgroup):
            for root, _dirs, files in os.walk(self.cgroup):
                if "cgroup.procs" in files:
                    try:
                        with open(os.path.join(root, "cgroup.procs")) as f:
                            found += [int(p) for p in f.read().split()]
                    except OSError:
                        pass
        return sorted(set(found))

    def cpu_usec(self):
        try:
            with open(self.cgroup + "/cpu.stat") as f:
                for line in f:
                    if line.startswith("usage_usec"):
                        return int(line.split()[1])
        except (OSError, TypeError):
            pass
        return 0

    def subgroups(self):
        out = {}
        if not self.cgroup:
            return out
        for root, _dirs, files in os.walk(self.cgroup):
            if "cpu.stat" not in files:
                continue
            rel = os.path.relpath(root, self.cgroup)
            try:
                with open(os.path.join(root, "cpu.stat")) as f:
                    usage = next(int(l.split()[1]) for l in f if l.startswith("usage_usec"))
            except (OSError, StopIteration):
                continue
            out[re.sub(r"\d+", "N", rel)] = out.get(re.sub(r"\d+", "N", rel), 0) + usage
        return out

    def processes(self, memory=False):
        main = self.main or self.main_pid()
        rows = {}
        for pid in self.pids():
            try:
                _comm, fields = read_stat("/proc/%d/stat" % pid)
                args = argv_of(pid)
                row = {"role": role_of(pid, main, args), "name": os.path.basename(args[0]) if args else "?",
                       "start": int(fields[19]), "ticks": int(fields[11]) + int(fields[12]),
                       "child_ticks": int(fields[13]) + int(fields[14]), "threads": int(fields[17])}
                if memory:
                    with open("/proc/%d/smaps_rollup" % pid) as f:
                        for line in f:
                            key = line.split(":")[0]
                            if key in MEM_KEYS:
                                row[key] = int(line.split()[1])
                    with open("/proc/%d/status" % pid) as f:
                        for line in f:
                            if line.startswith("VmHWM:"):
                                row["VmHWM"] = int(line.split()[1])
                    row["fds"] = len(os.listdir("/proc/%d/fd" % pid))
                rows[pid] = row
                self.known[pid] = row["start"]
            except (OSError, ValueError, IndexError):
                continue
        return rows

    def threads(self):
        out = {}
        main = self.main or self.main_pid()
        try:
            for tid in os.listdir("/proc/%d/task" % main):
                try:
                    comm, fields = read_stat("/proc/%d/task/%s/stat" % (main, tid))
                    out[int(tid)] = (comm, int(fields[11]) + int(fields[12]))
                except (OSError, ValueError, IndexError):
                    pass
        except OSError:
            pass
        return out

    def stop(self):
        before = self.pids()
        starts = {pid: self.known.get(pid) for pid in before}
        t0 = time.time()
        sh("systemctl", "stop", self.unit, check=False, timeout=120)
        stop_s = round(time.time() - t0, 2)
        left = []
        for pid in before:
            try:
                _comm, fields = read_stat("/proc/%d/stat" % pid)
            except (OSError, ValueError):
                continue
            if starts.get(pid) in (None, int(fields[19])) and fields[0] != "Z":
                left.append({"pid": pid, "argv": " ".join(argv_of(pid))[:160]})
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        sh("systemctl", "reset-failed", self.unit, check=False)
        return stop_s, left


def mem_by_role(rows):
    out = {}
    for row in rows.values():
        item = out.setdefault(row["role"], {"processes": 0, "threads": 0, "fds": 0})
        item["processes"] += 1
        item["threads"] += row.get("threads", 0)
        item["fds"] += row.get("fds", 0)
        for key in MEM_KEYS + ("VmHWM",):
            item[key + "_mb"] = round(item.get(key + "_mb", 0) + row.get(key, 0) / 1024, 2)
    total = {"processes": sum(v["processes"] for v in out.values())}
    for key in MEM_KEYS:
        total[key + "_mb"] = round(sum(v.get(key + "_mb", 0) for v in out.values()), 2)
    out["total"] = total
    return out


def cpu_by_role(rows0, rows1, seconds):
    ticks = {}
    for pid, row in rows1.items():
        old = rows0.get(pid)
        same = old is not None and old["start"] == row["start"]
        used = row["ticks"] + row["child_ticks"] - ((old["ticks"] + old["child_ticks"]) if same else 0)
        ticks[row["role"]] = ticks.get(row["role"], 0) + used
    return {role: round(t / CLK / seconds * 100, 3) for role, t in ticks.items()}, ticks


def window(service):
    return {"usec": service.cpu_usec(), "rows": service.processes(), "sub": service.subgroups(),
            "threads": service.threads(), "t": time.time()}


def window_delta(service, w0):
    w1 = window(service)
    seconds = w1["t"] - w0["t"]
    used = w1["usec"] - w0["usec"]
    roles_pct, role_ticks = cpu_by_role(w0["rows"], w1["rows"], seconds)
    sub = {k: round((v - w0["sub"].get(k, 0)) / seconds / 1e4, 3) for k, v in w1["sub"].items()
           if v - w0["sub"].get(k, 0) > 0}
    busy = []
    for tid, (comm, t1) in w1["threads"].items():
        t0 = w0["threads"].get(tid, (comm, 0))[1]
        if t1 > t0:
            busy.append((t1 - t0, comm))
    busy.sort(reverse=True)
    return {"seconds": round(seconds, 1), "cpu_usec": used, "cpu_pct": round(used / seconds / 1e4, 3),
            "roles_pct": roles_pct, "role_ticks": role_ticks, "subcgroups_pct": sub,
            "daemon_busy_threads": ["%s:%d" % (comm, t) for t, comm in busy[:12]]}


# --- the workload -----------------------------------------------------------

def write_config():
    with open(INSTALL + "/config.json", "w") as f:
        json.dump(CONFIG, f, indent=2)


def log_tail(path, lines=25):
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-lines:])
    except OSError as err:
        return str(err)


def wait_ready(t0, service, log_path, timeout=180):
    deadline = t0 + timeout
    checked = 0
    while time.time() < deadline:
        code, _ = quick("GET", "/readyz", timeout=2)
        if code == 200:
            return round(time.time() - t0, 3)
        if time.time() - checked > 1:
            checked = time.time()
            if not service.active():
                raise RuntimeError("the daemon exited before /readyz; its log ends:\n" + log_tail(log_path))
        time.sleep(0.05)
    raise RuntimeError("no /readyz 200 within %d s; the log ends:\n%s" % (timeout, log_tail(log_path)))


def plugin_view():
    code, body = quick("GET", "/api/plugins", timeout=10)
    if code != 200 or not isinstance(body, dict):
        return {}
    return {p.get("id"): {k: p.get(k) for k in ("version", "status", "enabled", "error", "runtime_error")
                          if p.get(k) not in (None, "")} for p in body.get("plugins") or []}


def wait_plugins(t0, timeout=180, enable=False, ids=PLUGINS, enable_ids=None):
    """Until every plugin of `ids` is active; with `enable`, first enables
    those of `enable_ids` (default `ids`) that are installed and disabled."""
    deadline = t0 + timeout
    view = {}
    enabled = set()
    while time.time() < deadline:
        view = plugin_view()
        if enable:
            for pid in enable_ids or ids:
                if pid in view and not view[pid].get("enabled") and pid not in enabled:
                    code, body = quick("POST", "/api/plugins/%s/state" % pid, {"enabled": True}, timeout=30)
                    log("enable", pid, code, "" if code == 200 else str(body)[:200])
                    enabled.add(pid)
        if all(view.get(pid, {}).get("status") == "active" for pid in ids):
            return round(time.time() - t0, 3), view
        time.sleep(0.1)
    raise RuntimeError("plugins not active within %d s: %s" % (timeout, json.dumps(view)[:800]))


def health_states():
    code, body = API.call("POST", "/api/plugins/vpn_core/actions/health_status", {"payload": {}})
    states = {}
    if code == 200 and isinstance(body, dict):
        for item in (body.get("result") or {}).get("items") or []:
            states[item.get("key")] = item.get("state")
    return states


def converged(topo):
    checks = {"handshakes": topo.handshakes()}
    states = health_states()
    checks["health"] = states
    checks["fwd_7080"] = topo.probe("abx", "192.0.2.1", 7080).get("ok", False)
    checks["fwd_7081_dropped"] = not topo.probe("abx", "192.0.2.1", 7081, timeout=2).get("ok", False)
    checks["nat_9001"] = topo.probe("abl", "192.0.2.2", 9001).get("ok", False)
    ok = (checks["handshakes"] == EXITS and all(states.get(k) == "healthy" for k in exit_keys())
          and checks["fwd_7080"] and checks["fwd_7081_dropped"] and checks["nat_9001"])
    return ok, checks


def wait_converged(topo, timeout):
    deadline = time.time() + timeout
    t0 = time.time()
    checks = {}
    while time.time() < deadline:
        ok, checks = converged(topo)
        if ok:
            return round(time.time() - t0, 2), checks
        time.sleep(2)
    return None, checks


def firewall_apply():
    result = API.action("firewall", "check")
    result = result.get("result", result) if isinstance(result, dict) else result
    payload = {"accept_warnings": result.get("token")} if isinstance(result, dict) and result.get("token") else {}
    API.action("firewall", "apply", payload)
    time.sleep(2)
    API.action("firewall", "confirm")


def create(path, payload):
    code, body = API.call("POST", path, payload)
    if code not in (200, 201):
        raise RuntimeError("POST %s: HTTP %s %s" % (path, code, str(body)[:400]))
    return body


def configure(keys):
    """The workload, through the API (prepare only)."""
    t0 = time.time()
    API.action("lan_core", "apply_network", LAN_PROFILE)
    for port in FORWARDS:
        create("/api/rules", {"in_interface": "wan", "in_ip": "192.0.2.1", "in_port": port, "out_interface": "brlan",
                              "out_ip": "192.168.10.20", "out_port": port, "protocol": "tcp", "enabled": True,
                              "remark": "ab %d" % port})
    create("/api/plugins/firewall/resources/settings", {"key": "default", "enabled": True, "data": {"interfaces": ["wan"]}})
    create("/api/plugins/firewall/resources/policies", {"key": "block7081", "enabled": True, "data": {
        "name": "block 7081", "protocol": "tcp", "ports": [7081], "default_action": "drop"}})
    firewall_apply()
    for i, item in enumerate(keys, 1):
        key = "wg%d" % i
        API.action("vpn_core", "set_key", {"key": key, "value": item["local_private"]})
        create("/api/plugins/vpn_core/resources/profiles", {"key": key, "enabled": True, "data": {
            "slot": i, "listen_port": 51820 + i, "addresses": ["10.77.%d.1/32" % i],
            "peers": [{"public_key": item["remote_public"], "endpoint": "192.0.2.2:%d" % (51840 + i),
                       "allowed_ips": ["0.0.0.0/0"]}]}})
        API.action("vpn_core", "apply", {"key": key})
    if SINGBOX:
        API.action("vpn_core", "set_core_config", {"key": "sb", "format": "native", "value": json.dumps(
            {"log": {"level": "warn"}, "outbounds": [{"type": "direct", "tag": "direct"}]})})
        create("/api/plugins/vpn_core/resources/profiles", {"key": "sb", "enabled": True, "data": {
            "driver": "sing_box", "upstream_interface": "wan", "slot": EXITS + 1, "core_path": SINGBOX}})
        API.action("vpn_core", "apply", {"key": "sb"})
    for key in exit_keys():
        API.action("vpn_core", "health_settings", {"key": key, "settings": {
            "enabled": True, "url": "http://203.0.113.1:8080/", "interval_seconds": 30, "timeout_ms": 3000,
            "expected_status": 200}})
    return round(time.time() - t0, 2)


def reapply(topo):
    """The workload's apply actions on stored configuration (a run whose
    restart did not bring it back by itself)."""
    done = []
    API.action("lan_core", "apply_network", LAN_PROFILE)
    done.append("lan_core.apply_network")
    for key in exit_keys():
        API.action("vpn_core", "apply", {"key": key})
        done.append("vpn_core.apply:" + key)
    if topo.probe("abx", "192.0.2.1", 7081, timeout=2).get("ok"):
        firewall_apply()
        done.append("firewall.apply")
    return done


def spare_rule_id():
    code, body = API.call("GET", "/api/rules")
    rules = body if isinstance(body, list) else (body or {}).get("rules", []) if isinstance(body, dict) else []
    for rule in rules:
        if rule.get("in_port") == SPARE:
            return rule.get("id")
    raise RuntimeError("spare rule %d not found" % SPARE)


def tc_reconcile():
    code, body = API.call("GET", "/api/kernel/runtime")
    if code != 200 or not isinstance(body, dict):
        return None, None
    for engine in body.get("engines") or []:
        if engine.get("name") == "tc":
            return engine.get("last_reconcile_at"), engine.get("last_reconcile_ms")
    return None, None


# --- measures -----------------------------------------------------------------

def timed(service, count, call, warm=3):
    for _ in range(warm):
        call()
    usec0 = service.cpu_usec()
    samples, failures = [], 0
    for _ in range(count):
        t0 = time.perf_counter()
        ok = call()
        samples.append(time.perf_counter() - t0)
        failures += 0 if ok else 1
    result = percentiles(samples)
    result["cpu_ms_per_call"] = round((service.cpu_usec() - usec0) / count / 1000, 3)
    result["failures"] = failures
    return result


def get_ok(path):
    return lambda: API.call("GET", path, admin=False)[0] == 200


def action_ok(plugin, name, payload):
    def call():
        code, body = API.call("POST", "/api/plugins/%s/actions/%s" % (plugin, name), {"payload": payload}, timeout=120)
        return code == 200
    return call


def reconcile_measure(service):
    rule = spare_rule_id()
    wall, seen, reported, misses = [], [], [], 0
    enabled = True
    for _ in range(RECONCILE_N):
        before, _ms = tc_reconcile()
        enabled = not enabled
        t0 = time.perf_counter()
        code, body = API.call("POST", "/api/rules/enabled?id=%s&enabled=%s" % (rule, "true" if enabled else "false"))
        wall.append(time.perf_counter() - t0)
        if code != 200:
            raise RuntimeError("toggle rule: HTTP %s %s" % (code, str(body)[:300]))
        deadline = time.time() + 15
        while time.time() < deadline:
            at, ms = tc_reconcile()
            if at and at != before:
                seen.append(time.perf_counter() - t0)
                if ms is not None:
                    reported.append(ms / 1000.0)
                break
            time.sleep(0.01)
        else:
            misses += 1
        time.sleep(0.5)
    if not enabled:
        API.call("POST", "/api/rules/enabled?id=%s&enabled=true" % rule)
    return {"toggle_api": percentiles(wall), "until_reconciled": percentiles(seen),
            "reported_last_reconcile": percentiles(reported), "not_seen": misses}


class Sampler(threading.Thread):
    def __init__(self, service):
        super().__init__(daemon=True)
        self.service = service
        self.stop_flag = threading.Event()
        self.peak = {}

    def run(self):
        while not self.stop_flag.is_set():
            try:
                for role, item in mem_by_role(self.service.processes(memory=True)).items():
                    peak = self.peak.setdefault(role, {})
                    for key, value in item.items():
                        if key.endswith("_mb") or key in ("threads", "fds", "processes"):
                            peak[key] = max(peak.get(key, 0), value)
            except Exception:  # noqa: BLE001 - a process came or went
                pass
            self.stop_flag.wait(1)


def stream_status(name):
    try:
        with open("%s/%s.json" % (RUN, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def iperf_rate(path):
    rates = []
    try:
        with open(path) as f:
            for line in f:
                # -P 2: the [SUM] line of each 5 s interval
                m = re.search(r"^\[SUM\].*?([\d.]+) ([KMG])bits/sec", line)
                if m and "sender" not in line and "receiver" not in line:
                    rates.append(float(m.group(1)) * {"K": 1e-3, "M": 1, "G": 1e3}[m.group(2)])
    except OSError:
        pass
    return round(statistics.median(rates), 1) if rates else None


def scan_log(path):
    out = {"lines": 0, "panic": [], "errors": []}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                out["lines"] += 1
                if re.search(r"panic|fatal|SIGSEGV", line, re.I):
                    out["panic"].append(line.strip()[:300])
                elif re.search(r"\berror\b|failed|refus", line, re.I):
                    out["errors"].append(line.strip()[:300])
    except OSError:
        pass
    out["error_count"] = len(out["errors"])
    out["errors"] = out["errors"][:40]
    out["panic"] = out["panic"][:20]
    return out


def version_line(binary):
    try:
        return sh(binary, "version", timeout=30).splitlines()[0]
    except (RuntimeError, IndexError, subprocess.TimeoutExpired) as err:
        return "?: %s" % err


def fresh_run_dir():
    if os.path.isdir(RUN):
        shutil.rmtree(RUN)
    os.makedirs(INSTALL)
    os.makedirs(RUN + "/tmp")


def save_log(src, dest):
    try:
        with open(src, "rb") as f, gzip.open(dest, "wb") as g:
            shutil.copyfileobj(f, g)
    except OSError:
        pass


def snapshot(service, path, pins=BPF_STATE, resources=None, unit=None):
    import ab_state  # noqa: E402 - next to this file
    try:
        state = ab_state.snap(ab_state.Api("http://127.0.0.1:%d" % PORT, TOKEN, ADMIN), unit=unit or service.unit,
                              pins=pins, resources=resources)
        with open(path, "w") as f:
            json.dump(state, f, indent=1, sort_keys=True)
        return state
    except Exception as err:  # noqa: BLE001 - a snapshot never fails a run
        log("snapshot failed:", err)
        return None


# --- modes --------------------------------------------------------------------

def prepare():
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    fresh_run_dir()
    keys = wg_keys()
    with open(AB + "/keys.json", "w") as f:
        json.dump(keys, f)
    os.chmod(AB + "/keys.json", 0o600)
    shutil.copytree(AB + "/plugins", INSTALL + "/plugins", symlinks=True)
    shutil.copy2(AB + "/bin/%s/veer" % PREPARE_VERSION, INSTALL + "/veer")
    write_config()
    topo = Topology(keys)
    service = Service(PREPARE_VERSION, "prepare")
    report = {"version": PREPARE_VERSION, "binary": version_line(INSTALL + "/veer"), "singbox": bool(SINGBOX),
              "exits": EXITS}
    log_path = RUN + "/veer.log"
    started = False
    try:
        topo.up()
        t0 = time.time()
        service.start(log_path)
        started = True
        report["readyz_s"] = wait_ready(t0, service, log_path)
        report["plugins_active_s"], report["plugins"] = wait_plugins(t0, enable=True)
        log("prepare:", PREPARE_VERSION, "ready", report["readyz_s"], "s; plugins", report["plugins"])
        report["configure_s"] = configure(keys)
        report["converge_s"], report["checks"] = wait_converged(topo, 150)
        log("prepare: configured in", report["configure_s"], "s; converged", report["converge_s"], report["checks"])
        if report["converge_s"] is None:
            raise RuntimeError("the prepared workload did not converge: %s" % json.dumps(report["checks"]))
        snapshot(service, RESULTS + "/snap-prepare.json")
    finally:
        API.close()
        if started:
            report["stop_s"], report["left_after_stop"] = service.stop()
        topo.down()
        save_log(log_path, RESULTS + "/prepare-veer.log.gz")
        report["log"] = scan_log(log_path)
        with open(RESULTS + "/prepare.json", "w") as f:
            json.dump(report, f, indent=1)
    names = sorted(n for n in os.listdir(INSTALL) if n not in ("veer",))
    sh("tar", "-czf", AB + "/install.tgz", "-C", INSTALL, *names)
    log("prepare: install snapshot", names, os.path.getsize(AB + "/install.tgz"), "bytes")
    shutil.rmtree(RUN)


def run(version, round_no):
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    with open(AB + "/keys.json") as f:
        keys = json.load(f)
    if len(keys) != EXITS:
        raise SystemExit("keys.json has %d exits, AB_EXITS is %d" % (len(keys), EXITS))
    fresh_run_dir()
    sh("tar", "-xzf", AB + "/install.tgz", "-C", INSTALL)
    shutil.copy2(AB + "/bin/%s/veer" % version, INSTALL + "/veer")
    tag = "r%s" % round_no
    name = "round%s-%s" % (round_no, version)
    log_path = RUN + "/veer.log"
    result = {"version": version, "round": int(round_no), "binary": version_line(INSTALL + "/veer"),
              "kernel": os.uname().release, "cpus": os.cpu_count(), "errors": [],
              "params": {"exits": EXITS, "singbox": bool(SINGBOX), "idle_s": IDLE, "settle_s": SETTLE, "flaps": FLAPS,
                         "api_n": API_N, "action_n": ACTION_N, "apply_n": APPLY_N, "reconcile_n": RECONCILE_N,
                         "load_rate": LOAD_RATE}}
    topo = Topology(keys)
    service = Service(version, tag)
    started = False
    stop_streams = RUN + "/stop-streams"
    try:
        topo.up()
        # cold start
        t0 = time.time()
        service.start(log_path)
        started = True
        readyz = wait_ready(t0, service, log_path)
        plugins_s, plugins = wait_plugins(t0)
        service.main_pid()
        result["cold_start"] = {"readyz_s": readyz, "plugins_active_s": plugins_s, "plugins": plugins}
        log(name, "ready after", readyz, "s, plugins active after", plugins_s, "s")

        # convergence: by itself, else the apply actions once
        self_s, checks = wait_converged(topo, SELF_CONVERGE)
        result["converge"] = {"by_itself_s": self_s, "checks_first": checks}
        if self_s is None:
            usec0, ta = service.cpu_usec(), time.time()
            result["converge"]["reapplied"] = reapply(topo)
            result["converge"]["reapply"] = {"wall_s": round(time.time() - ta, 2),
                                             "cpu_ms": round((service.cpu_usec() - usec0) / 1000, 1)}
            after_s, checks = wait_converged(topo, 150)
            result["converge"]["after_reapply_s"] = after_s
            if after_s is None:
                raise RuntimeError("workload did not converge: %s" % json.dumps(checks))
        result["converge"]["checks"] = checks
        result["converge"]["since_start_s"] = round(time.time() - t0, 2)
        log(name, "converged", result["converge"])

        topo.spawn("abx", ["python3", "-I", SELF, "kit", "stream", "192.0.2.1", "7080", RUN + "/stream-fwd.json", stop_streams])
        topo.spawn("abl", ["python3", "-I", SELF, "kit", "stream", "192.0.2.2", "9001", RUN + "/stream-nat.json", stop_streams])
        snapshot(service, "%s/snap-%s-start.json" % (RESULTS, name))

        # idle
        time.sleep(SETTLE)
        w0 = window(service)
        time.sleep(IDLE)
        result["idle"] = window_delta(service, w0)
        result["memory_idle"] = mem_by_role(service.processes(memory=True))
        result["streams_before_load"] = {s: stream_status(s) for s in ("stream-fwd", "stream-nat")}
        log(name, "idle", {k: result["idle"][k] for k in ("cpu_pct", "roles_pct")},
            "memory", {r: v.get("Pss_mb") for r, v in result["memory_idle"].items()})

        # load: traffic, API, actions, reconcile; memory sampled
        iperf_fwd, iperf_nat = RUN + "/iperf-fwd.txt", RUN + "/iperf-nat.txt"
        clients = [topo.spawn("abx", ["iperf3", "-c", "192.0.2.1", "-p", "5201", "-t", "3600", "-b", LOAD_RATE, "-P", "2",
                                      "-i", "5", "--forceflush"], out=open(iperf_fwd, "w")),
                   topo.spawn("abl", ["iperf3", "-c", "192.0.2.2", "-p", "5202", "-t", "3600", "-b", LOAD_RATE, "-P", "2",
                                      "-i", "5", "--forceflush"], out=open(iperf_nat, "w"))]
        sampler = Sampler(service)
        sampler.start()
        w0 = window(service)
        time.sleep(3)
        load = {"api": {}, "actions": {}}
        for path in API_PATHS:
            load["api"][path] = timed(service, API_N, get_ok(path))
        log(name, "api", {p: (v.get("p50_ms"), v.get("p95_ms")) for p, v in load["api"].items()})
        actions = (
            ("vpn_core.inspect", ACTION_N, action_ok("vpn_core", "inspect", {"key": "wg1"})),
            ("vpn_core.health_status", ACTION_N, action_ok("vpn_core", "health_status", {})),
            ("lan_core.traffic_stats", ACTION_N, action_ok("lan_core", "traffic_stats", {"key": "lan"})),
            ("firewall.status", ACTION_N, action_ok("firewall", "status", {})),
            ("vpn_core.apply", APPLY_N, action_ok("vpn_core", "apply", {"key": "wg1"})),
            ("lan_core.apply_network", APPLY_N, action_ok("lan_core", "apply_network", LAN_PROFILE)),
        )
        for label, count, call in actions:
            load["actions"][label] = timed(service, count, call, warm=2)
        log(name, "actions", {a: (v.get("p50_ms"), v.get("p95_ms")) for a, v in load["actions"].items()})
        load["reconcile"] = reconcile_measure(service)
        log(name, "reconcile", load["reconcile"])
        time.sleep(3)
        load["cpu"] = window_delta(service, w0)
        sampler.stop_flag.set()
        sampler.join(timeout=10)
        load["memory_end"] = mem_by_role(service.processes(memory=True))
        load["memory_peak"] = sampler.peak
        for proc in clients:
            proc.terminate()
        time.sleep(1)
        load["iperf_mbit"] = {"fwd": iperf_rate(iperf_fwd), "nat": iperf_rate(iperf_nat)}
        result["load"] = load
        log(name, "load memory peak", {r: v.get("Pss_mb") for r, v in sampler.peak.items()}, "iperf", load["iperf_mbit"])

        # WAN link flaps
        idle_rate = result["idle"]["cpu_usec"] / result["idle"]["seconds"]
        idle_roles = result["idle"]["role_ticks"]
        w0 = window(service)
        for _ in range(FLAPS):
            topo.flap()
            time.sleep(9)
        flap = window_delta(service, w0)
        seconds = flap["seconds"]
        flaps = {"count": FLAPS, "cpu_ms_total": round(flap["cpu_usec"] / 1000, 1),
                 "extra_cpu_ms_per_flap": round((flap["cpu_usec"] - idle_rate * seconds) / max(FLAPS, 1) / 1000, 2),
                 "extra_ms_per_flap_by_role": {
                     role: round((t - idle_roles.get(role, 0) / result["idle"]["seconds"] * seconds) / CLK * 1000 / max(FLAPS, 1), 1)
                     for role, t in flap["role_ticks"].items()},
                 "daemon_busy_threads": flap["daemon_busy_threads"]}
        time.sleep(15)
        flaps["default_route_after"] = bool(sh("ip", "route", "show", "default", check=False))
        recovered, checks = wait_converged(topo, 120)
        flaps["recovered_s"] = recovered
        flaps["checks_after"] = checks
        result["flaps"] = flaps
        log(name, "flaps", {k: v for k, v in flaps.items() if k != "checks_after"})

        snapshot(service, "%s/snap-%s-end.json" % (RESULTS, name))
        with open(stop_streams, "w"):
            pass
        time.sleep(2)
        result["streams"] = {s: stream_status(s) for s in ("stream-fwd", "stream-nat")}
        result["nat_peers"] = sorted(set(open(RUN + "/peers-9001").read().split())) if os.path.exists(RUN + "/peers-9001") else []
    except Exception as err:  # noqa: BLE001 - recorded, then the run fails
        result["errors"].append("%s: %s" % (type(err).__name__, err))
        log(name, "FAILED:", err)
    finally:
        API.close()
        if started:
            result["stop_s"], result["left_after_stop"] = service.stop()
        topo.down()
        save_log(log_path, "%s/%s-veer.log.gz" % (RESULTS, name))
        result["log"] = scan_log(log_path)
        with open("%s/%s.json" % (RESULTS, name), "w") as f:
            json.dump(result, f, indent=1)
        log(name, "stop", result.get("stop_s"), "left", result.get("left_after_stop"), "log errors",
            result["log"]["error_count"], "panics", len(result["log"]["panic"]))
        shutil.rmtree(RUN, ignore_errors=True)
    return 1 if result["errors"] else 0


# --- 5c: one API path, traced (the §3 profile step for an API latency) ----------

PROBE_PATHS = tuple(p for p in os.environ.get("AB_PROBE_PATHS", "/api/egress-nats /api/rules").split() if p)
PROBE_N = int(os.environ.get("AB_PROBE_N", "1000"))
PROBE_TAG = os.environ.get("AB_PROBE_TAG", "")


def probe_api(version):
    """The daemon converged on the 5a workload without load; per path in
    AB_PROBE_PATHS: latency over AB_PROBE_N calls, `perf stat` (context
    switches, task clock) over AB_PROBE_N calls, `strace -c -f` over 300
    calls and a full `strace -f -tt -T` of 10 calls, all on the daemon's
    threads only (results/probe-VERSION*)."""
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    with open(AB + "/keys.json") as f:
        keys = json.load(f)
    fresh_run_dir()
    sh("tar", "-xzf", AB + "/install.tgz", "-C", INSTALL)
    shutil.copy2(AB + "/bin/%s/veer" % version, INSTALL + "/veer")
    name = "probe-%s%s" % (version, PROBE_TAG)
    log_path = RUN + "/veer.log"
    result = {"version": version, "binary": version_line(INSTALL + "/veer"), "errors": [], "paths": {},
              "daemon_env": DAEMON_ENV}
    topo = Topology(keys)
    service = Service(version, "probe")
    started = False
    try:
        topo.up()
        t0 = time.time()
        service.start(log_path)
        started = True
        wait_ready(t0, service, log_path)
        wait_plugins(t0)
        pid = service.main_pid()
        if wait_converged(topo, SELF_CONVERGE)[0] is None:
            reapply(topo)
            wait_converged(topo, 150)
        time.sleep(SETTLE)
        for path in PROBE_PATHS:
            call = get_ok(path)
            tag = path.strip("/").replace("/", "_")
            out = {"plain": timed(service, PROBE_N, call)}
            stat_file = "%s/%s-%s-perfstat.txt" % (RESULTS, name, tag)
            perf = subprocess.Popen(["perf", "stat", "-e", "task-clock,context-switches,cpu-migrations,page-faults",
                                     "-p", str(pid), "-o", stat_file], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
            out["under_perf_stat"] = timed(service, PROBE_N, call, warm=0)
            perf.send_signal(signal.SIGINT)
            perf.wait(timeout=30)
            for label, args, count in (("strace-c", ["-c", "-f"], 300), ("strace-tt", ["-f", "-tt", "-T", "-s", "96"], 10)):
                trace_file = "%s/%s-%s-%s.txt" % (RESULTS, name, tag, label)
                tracer = subprocess.Popen(["strace"] + args + ["-o", trace_file, "-p", str(pid)],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1.0)
                out[label] = timed(service, count, call, warm=0)
                time.sleep(0.3)
                tracer.send_signal(signal.SIGINT)
                tracer.wait(timeout=30)
            result["paths"][path] = out
            log(name, path, {k: (v.get("p50_ms"), v.get("p95_ms"), v.get("cpu_ms_per_call")) for k, v in out.items()})
        result["threads"] = sorted(open("/proc/%d/task/%s/comm" % (pid, t)).read().strip()
                                   for t in os.listdir("/proc/%d/task" % pid))
        with open("/proc/%d/smaps_rollup" % pid) as f:
            result["smaps_rollup"] = f.read()
        with open("/proc/%d/status" % pid) as f:
            result["thp_disabled"] = [l.strip() for l in f if l.startswith("THP_enabled")]
    except Exception as err:  # noqa: BLE001 - recorded, then the run fails
        result["errors"].append("%s: %s" % (type(err).__name__, err))
        log(name, "FAILED:", err)
    finally:
        API.close()
        if started:
            result["stop_s"], result["left_after_stop"] = service.stop()
        topo.down()
        save_log(log_path, "%s/%s-veer.log.gz" % (RESULTS, name))
        with open("%s/%s.json" % (RESULTS, name), "w") as f:
            json.dump(result, f, indent=1)
        shutil.rmtree(RUN, ignore_errors=True)
    return 1 if result["errors"] else 0


# --- 5b: helpers ----------------------------------------------------------------

TRAFFIC = ("stream-fwd", "stream-nat", "udp-nat")
# Daemon log lines about the hand-over (Go and Rust log the same texts).
HANDOVER_LINE = re.compile(r"hot restart|handoff|adopt|preserv|predecessor|successor|cold restart", re.I)
ADOPTED_LINE = re.compile(r"adopting pinned (tc|xdp) maps|copied pinned tc maps|adopted \d+ process\(es\)|"
                          r"kept state maps|took over \d+ predecessor|loaded \d+ preserved process")
COLD_LINE = re.compile(r"\(cold restart\)|falling back to full cleanup|cleaning stale hot restart state|"
                       r"discarding pinned state|starts? empty|cannot keep the previous|not adopted|"
                       r"no plugin object took|handoff unavailable|detaching the dispatcher instead|"
                       r"stopping \d+ unclaimed")
# Counters that must grow while the streams run and a probe hits the firewall.
KEY_COUNTERS = (r"^rule 7080 bytes_(in|out)$", r"^egress_nat \S+ bytes_(in|out)$", r"^firewall block7081 drop$")


def load_keys():
    with open(AB + "/keys.json") as f:
        keys = json.load(f)
    if len(keys) != EXITS:
        raise SystemExit("keys.json has %d exits, AB_EXITS is %d" % (len(keys), EXITS))
    return keys


def converge(topo, t0):
    """Convergence by itself, else the workload's apply actions once (as a run)."""
    self_s, checks = wait_converged(topo, SELF_CONVERGE)
    out = {"by_itself_s": self_s, "checks_first": checks}
    if self_s is None:
        out["reapplied"] = reapply(topo)
        after_s, checks = wait_converged(topo, 150)
        out["after_reapply_s"] = after_s
        if after_s is None:
            raise RuntimeError("workload did not converge: %s" % json.dumps(checks))
    out["checks"] = checks
    out["since_start_s"] = round(time.time() - t0, 2)
    return out


def start_traffic(topo, stop):
    """The long TCP streams through the 7080 forward and the egress NAT, and
    the UDP stream through the NAT."""
    topo.spawn("abx", ["python3", "-I", SELF, "kit", "stream", "192.0.2.1", "7080", RUN + "/stream-fwd.json", stop])
    topo.spawn("abl", ["python3", "-I", SELF, "kit", "stream", "192.0.2.2", "9001", RUN + "/stream-nat.json", stop])
    topo.spawn("abl", ["python3", "-I", SELF, "kit", "udp", "192.0.2.2", str(UDP_PORT), RUN + "/udp-nat.json", stop])


def read_words(path):
    try:
        with open(path) as f:
            return [line.split()[0] for line in f if line.strip()]
    except OSError:
        return []


def traffic_check(window=None):
    """Per stream: alive (no error, a status written in the last 5 s), its
    longest gap and gaps over 1 s, and with window=(t0, t1) the longest gap
    overlapping that window; the UDP losses; the UDP peers the echo server
    saw (one: the NAT kept its mapping)."""
    now = time.time()
    out = {}
    for name in TRAFFIC:
        s = stream_status(name)
        item = {"ok": bool(s.get("ok")), "alive": bool(s.get("ok")) and now - (s.get("t") or 0) < 5,
                "max_gap_ms": s.get("max_gap_ms"), "max_gap_at": s.get("max_gap_at"),
                "gaps_over_1s": s.get("gaps_over_1s")}
        if window:
            t0, t1 = window
            item["window_gap_ms"] = max([ms for at, ms in s.get("long_gaps") or [] if at > t0 and at - ms / 1000 < t1]
                                        or [0])
        if s.get("error"):
            item["error"] = s["error"]
        if name.startswith("udp"):
            item.update({k: s.get(k) for k in ("sent", "received", "lost", "errors", "max_rtt_ms")})
        else:
            item["seq"] = s.get("seq")
        out[name] = item
    out["udp_peers"] = read_words(RUN + "/peers-udp")
    return out


def log_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def scan_segment(path, start=0, end=None):
    """Error, panic and hand-over lines of a byte range of the daemon log."""
    try:
        with open(path, "rb") as f:
            f.seek(start or 0)
            data = f.read(-1 if end is None else max(0, end - (start or 0)))
    except OSError as err:
        return {"error": str(err)}
    out = {"bytes": len(data), "lines": 0, "errors": [], "panic": [], "handover": [], "adopted": [], "cold": []}
    for line in data.decode(errors="replace").splitlines():
        out["lines"] += 1
        text = line.strip()[:300]
        if re.search(r"panic|fatal|SIGSEGV", line, re.I):
            out["panic"].append(text)
        elif re.search(r"\berror\b|failed|refus", line, re.I):
            out["errors"].append(text)
        if HANDOVER_LINE.search(line):
            out["handover"].append(text)
        if ADOPTED_LINE.search(line):
            out["adopted"].append(text)
        if COLD_LINE.search(line):
            out["cold"].append(text)
    for key, cap in (("errors", 60), ("panic", 20), ("handover", 80), ("adopted", 40), ("cold", 40)):
        out[key + "_count"] = len(out[key])
        out[key] = out[key][:cap]
    return out


def listing(path):
    out = []
    for root, dirs, files in os.walk(path):
        rel = os.path.relpath(root, path)
        out += [os.path.normpath(os.path.join(rel, name)) for name in dirs + files]
    return sorted(out)


def process_fate(a, b):
    """Per role: the processes (PID and start time) kept across the
    hand-over, gone and new."""
    pa = (a or {}).get("processes") or {}
    pb = (b or {}).get("processes") or {}
    out = {"daemon": [pa.get("daemon_pid"), pb.get("daemon_pid")]}
    roles_a, roles_b = pa.get("roles") or {}, pb.get("roles") or {}
    for role in sorted(set(roles_a) | set(roles_b)):
        before = {(p["pid"], p["start"]): p for p in roles_a.get(role, [])}
        after = {(p["pid"], p["start"]): p for p in roles_b.get(role, [])}
        kept = sorted("%d %s" % (k[0], before[k]["name"]) for k in before if k in after)
        gone = sorted("%d %s" % (k[0], before[k]["name"]) for k in before if k not in after)
        new = sorted("%d %s" % (k[0], after[k]["name"]) for k in after if k not in before)
        fate = "kept" if before and not gone and not new else "replaced" if gone and new and not kept else \
            "none" if not before and not after else "gone" if gone and not new and not kept else \
            "new" if new and not before else "mixed"
        out[role] = {"fate": fate, "kept": kept, "gone": gone, "new": new}
    return out


def counter_view(snap):
    out = {}
    snap = snap or {}
    rules = snap.get("rules") or {}
    for rid, c in (snap.get("rule_counters") or {}).items():
        port = (rules.get(rid) or {}).get("in_port", "id" + rid)
        for key in ("total_conns", "bytes_in", "bytes_out"):
            out["rule %s %s" % (port, key)] = (c or {}).get(key)
    for nid, c in (snap.get("egress_nat_counters") or {}).items():
        for key in ("total_conns", "bytes_in", "bytes_out"):
            out["egress_nat %s %s" % (nid, key)] = (c or {}).get(key)
    fw = snap.get("firewall_status") or {}
    for policy in fw.get("policies") or []:
        for key, value in (policy.get("counters") or {}).items():
            out["firewall %s %s" % (policy.get("key"), key)] = value
    for key, value in (fw.get("global") or {}).items():
        out["firewall global %s" % key] = value
    for dev, item in (snap.get("wireguard") or {}).items():
        out["wireguard %s rx" % dev] = sum(p.get("transfer_rx", 0) for p in (item.get("peers") or {}).values())
    return out


def counter_change(a, b):
    """Counters that went down (a reset) or grew from a to b; keep_counting:
    the key counters (the 7080 rule, the egress NAT, the firewall's drop of
    7081) all grew."""
    va, vb = counter_view(a), counter_view(b)
    number = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)  # noqa: E731
    down = {k: [va[k], vb[k]] for k in va if number(va[k]) and number(vb.get(k)) and vb[k] < va[k]}
    grew = sorted(k for k in vb if number(vb[k]) and vb[k] > (va.get(k) if number(va.get(k)) else 0))
    key = {pattern: [k for k in grew if re.match(pattern, k)] for pattern in KEY_COUNTERS}
    return {"went_down": down, "grew": grew, "keep_counting": all(key.values()),
            "key_counters": {k: [va.get(k), vb.get(k)] for k in sorted(vb) if any(re.match(p, k) for p in KEY_COUNTERS)}}


def hot_restart_check(binary, install, env):
    """bootstrap.sh's pre-check (`veer hot-restart check`) with TO's binary."""
    try:
        r = subprocess.run([binary, "hot-restart", "check", "--json", "--install-dir", install], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, **env))
    except (OSError, subprocess.TimeoutExpired) as err:
        return {"error": str(err)}
    try:
        body = json.loads(r.stdout)
    except ValueError:
        body = {"text": r.stdout[-1500:]}
    return {"rc": r.returncode, "verdict": body.get("verdict") if isinstance(body, dict) else None, "report": body,
            "stderr": r.stderr.strip()[-500:]}


def state_diff(a, b):
    import ab_state  # noqa: E402 - next to this file
    if not a or not b:
        return ["a snapshot is missing"]
    return ab_state.diff(a, b)


# --- 5b: hot restart with live traffic --------------------------------------------

def handover(from_v, to_v):
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    keys = load_keys()
    fresh_run_dir()
    sh("tar", "-xzf", AB + "/install.tgz", "-C", INSTALL)
    shutil.copy2(AB + "/bin/%s/veer" % from_v, INSTALL + "/veer")
    name = "handover-%s-%s" % (from_v, to_v)
    log_path = RUN + "/veer.log"
    marker = RUN + "/hot-restart.marker"
    stop = RUN + "/stop-streams"
    result = {"from": from_v, "to": to_v, "errors": [], "kernel": os.uname().release, "cpus": os.cpu_count(),
              "binaries": {v: version_line(AB + "/bin/%s/veer" % v) for v in (from_v, to_v)},
              "params": {"exits": EXITS, "singbox": bool(SINGBOX), "settle_s": HO_SETTLE, "after_s": HO_AFTER,
                         "count_s": HO_COUNT}}
    topo = Topology(keys)
    service = Service("ho", "%s-%s" % (from_v, to_v))
    started = False
    snaps, offsets = {}, {}
    try:
        topo.up()
        topo.udp_server()
        t0 = time.time()
        service.start(log_path)
        started = True
        readyz = wait_ready(t0, service, log_path)
        plugins_s, _ = wait_plugins(t0)
        service.main_pid()
        result["cold_start"] = {"readyz_s": readyz, "plugins_active_s": plugins_s}
        result["converge_from"] = converge(topo, t0)
        log(name, from_v, "ready after", readyz, "s; converged", result["converge_from"])

        start_traffic(topo, stop)
        time.sleep(HO_SETTLE)
        snaps["before"] = snapshot(service, "%s/snap-%s-before.json" % (RESULTS, name), resources=RESOURCE_KINDS)
        result["traffic_before"] = traffic_check()
        result["state_before"] = {"runtime_state": listing(RUN + "/state"), "pins": listing(BPF_STATE)}
        log(name, "traffic before", result["traffic_before"])

        # The hot restart as deploy.sh does it (bootstrap.sh's check first).
        env = {"VEER_BPF_STATE_DIR": BPF_STATE, "VEER_RUNTIME_STATE_DIR": RUN + "/state",
               "VEER_HOT_RESTART_MARKER": marker, "TMPDIR": RUN + "/tmp"}
        result["hot_restart_check"] = hot_restart_check(AB + "/bin/%s/veer" % to_v, INSTALL, env)
        log(name, "hot-restart check verdict", result["hot_restart_check"].get("verdict"))
        offsets["restart"] = log_size(log_path)
        sh("install", "-m", "755", AB + "/bin/%s/veer" % to_v, INSTALL + "/veer")
        open(marker, "w").close()
        t1 = time.time()
        service.restart()
        returned = round(time.time() - t1, 3)
        offsets["started"] = log_size(log_path)
        readyz = wait_ready(t1, service, log_path)
        os.remove(marker)
        service.main_pid()
        plugins_s, plugins = wait_plugins(t1)
        conv_s, checks = wait_converged(topo, 150)
        result["hot_restart"] = {"at": round(t1, 3), "restart_returned_s": returned, "readyz_s": readyz,
                                 "plugins_active_s": plugins_s, "plugins": plugins,
                                 "converged_s": None if conv_s is None else round(time.time() - t1, 2),
                                 "checks": checks}
        log(name, "restart returned after", returned, "s, ready after", readyz, "s, converged",
            result["hot_restart"]["converged_s"], checks)
        time.sleep(HO_AFTER)
        snaps["after"] = snapshot(service, "%s/snap-%s-after.json" % (RESULTS, name), resources=RESOURCE_KINDS)
        result["state_after"] = {"runtime_state": listing(RUN + "/state"), "pins": listing(BPF_STATE)}
        time.sleep(HO_COUNT)
        result["probe_7081"] = topo.probe("abx", "192.0.2.1", 7081, timeout=2)
        snaps["later"] = snapshot(service, "%s/snap-%s-later.json" % (RESULTS, name), resources=RESOURCE_KINDS)
        offsets["end"] = log_size(log_path)
        result["traffic"] = traffic_check(window=(t1, time.time()))
        result["processes"] = process_fate(snaps["before"], snaps["after"])
        result["counters_handover"] = counter_change(snaps["before"], snaps["after"])
        result["counters_after"] = counter_change(snaps["after"], snaps["later"])
        result["diff"] = state_diff(snaps["before"], snaps["after"])
        log(name, "traffic", result["traffic"])
        log(name, "processes", {k: v.get("fate") if isinstance(v, dict) else v for k, v in result["processes"].items()})
        log(name, "diff", len(result["diff"]), "line(s)", result["diff"][:20])
    except Exception as err:  # noqa: BLE001 - recorded, then the run fails
        result["errors"].append("%s: %s" % (type(err).__name__, err))
        log(name, "FAILED:", err)
    finally:
        open(stop, "w").close()
        time.sleep(1.5)
        result["traffic_end"] = traffic_check()
        API.close()
        if os.path.exists(marker):
            os.remove(marker)  # the final stop is a full one
        if started:
            result["stop_s"], result["left_after_stop"] = service.stop()
        topo.down()
        save_log(log_path, "%s/%s-veer.log.gz" % (RESULTS, name))
        cut = [0, offsets.get("restart"), offsets.get("started"), offsets.get("end"), None]
        result["log"] = {"whole": scan_log(log_path)}
        if offsets.get("restart") is not None:
            result["log"]["from"] = scan_segment(log_path, 0, offsets["restart"])
        if offsets.get("started") is not None:
            result["log"]["handover"] = scan_segment(log_path, offsets["restart"], offsets["started"])
            result["log"]["to"] = scan_segment(log_path, offsets["started"], offsets.get("end"))
        if offsets.get("end") is not None:
            result["log"]["stop"] = scan_segment(log_path, offsets["end"], None)
        result["log_offsets"] = cut
        result["checks"] = handover_checks(result)
        with open("%s/%s.json" % (RESULTS, name), "w") as f:
            json.dump(result, f, indent=1)
        failed = [k for k, ok in result["checks"].items() if not ok]
        log(name, "checks:", "all %d passed" % len(result["checks"]) if not failed else "FAILED %s" % failed)
        shutil.rmtree(RUN, ignore_errors=True)
    return 1 if result["errors"] else 0


def handover_checks(r):
    """The 5b pass conditions that one hand-over can show by itself (the
    comparison with go -> go is handover-summary's)."""
    checks = {"run completed": not r.get("errors")}
    traffic = r.get("traffic") or {}
    for name in TRAFFIC:
        s = traffic.get(name) or {}
        checks["%s alive, no reset" % name] = bool(s.get("alive"))
        checks["%s no stall over 1 s" % name] = s.get("max_gap_ms") is not None and s["max_gap_ms"] <= 1000 \
            and not s.get("gaps_over_1s")
    checks["udp NAT mapping kept (one peer)"] = len(traffic.get("udp_peers") or []) == 1
    hot = r.get("hot_restart") or {}
    checks["ready and converged after the restart"] = hot.get("converged_s") is not None
    logs = r.get("log") or {}
    adopted = (logs.get("handover") or {}).get("adopted", []) + (logs.get("to") or {}).get("adopted", [])
    checks["tc maps adopted"] = any("adopting pinned tc maps" in line for line in adopted)
    checks["no cold restart"] = not any((logs.get(k) or {}).get("cold") for k in ("handover", "to"))
    checks["no panic"] = not any((seg or {}).get("panic") for key, seg in logs.items() if key != "whole")
    checks["no error line during or after the hand-over"] = not any((logs.get(k) or {}).get("errors")
                                                                    for k in ("handover", "to", "stop"))
    checks["counters not reset"] = bool(r.get("counters_handover")) and not r["counters_handover"].get("went_down")
    checks["counters keep counting"] = bool((r.get("counters_after") or {}).get("keep_counting"))
    procs = r.get("processes") or {}
    for role in ("keeper", "managed"):
        checks["%s kept" % role] = (procs.get(role) or {}).get("fate") == "kept"
    return checks


def norm_line(text):
    """A log or diff line without its time stamp and numbers (for comparing
    runs)."""
    text = re.sub(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)? ", "", str(text))
    return re.sub(r"\d+", "N", text)


def compare_with_reference(r, ref):
    """Every difference of a hand-over from go -> go that the pass condition
    cares about."""
    out = []
    for role in sorted(set(k for k in (r.get("processes") or {}) if k != "daemon") |
                       set(k for k in (ref.get("processes") or {}) if k != "daemon")):
        mine = ((r.get("processes") or {}).get(role) or {}).get("fate")
        theirs = ((ref.get("processes") or {}).get(role) or {}).get("fate")
        if mine != theirs:
            out.append("processes %s: %s (go -> go: %s)" % (role, mine, theirs))
    for key, label in (("diff", "snapshot diff"),):
        mine = {norm_line(x) for x in r.get(key) or []}
        theirs = {norm_line(x) for x in ref.get(key) or []}
        out += ["%s only here: %s" % (label, x) for x in sorted(mine - theirs)]
        out += ["%s only in go -> go: %s" % (label, x) for x in sorted(theirs - mine)]
    for segment in ("handover", "to", "stop"):
        for kind in ("errors", "panic", "cold"):
            mine = {norm_line(x) for x in ((r.get("log") or {}).get(segment) or {}).get(kind) or []}
            theirs = {norm_line(x) for x in ((ref.get("log") or {}).get(segment) or {}).get(kind) or []}
            out += ["log %s %s only here: %s" % (segment, kind, x) for x in sorted(mine - theirs)]
    mine = {norm_line(re.sub(r"=.*", "", x)) for seg in ("handover", "to")
            for x in ((r.get("log") or {}).get(seg) or {}).get("adopted") or []}
    theirs = {norm_line(re.sub(r"=.*", "", x)) for seg in ("handover", "to")
              for x in ((ref.get("log") or {}).get(seg) or {}).get("adopted") or []}
    out += ["adoption line only in go -> go: %s" % x for x in sorted(theirs - mine)]
    out += ["adoption line only here: %s" % x for x in sorted(mine - theirs)]
    for key in ("runtime_state", "pins"):
        mine = (r.get("state_after") or {}).get(key)
        theirs = (ref.get("state_after") or {}).get(key)
        if mine != theirs:
            out.append("%s left after the hand-over: %s (go -> go: %s)" % (key, mine, theirs))
    checks, ref_checks = r.get("checks") or {}, ref.get("checks") or {}
    out += ["check %s: %s (go -> go: %s)" % (k, checks.get(k), ref_checks.get(k)) for k in sorted(checks)
            if checks.get(k) != ref_checks.get(k)]
    return out


def handover_summary():
    runs = {}
    for entry in sorted(os.listdir(RESULTS)):
        m = re.match(r"handover-([a-z0-9]+)-([a-z0-9]+)\.json$", entry)
        if m:
            with open(os.path.join(RESULTS, entry)) as f:
                runs[(m.group(1), m.group(2))] = json.load(f)
    order = [k for k in (("go", "go"), ("rust", "rust"), ("go", "rust"), ("rust", "go")) if k in runs]
    order += [k for k in sorted(runs) if k not in order]
    ref = runs.get(("go", "go"))
    lines = ["| hand-over | UDP gap ms (lost) | TCP fwd / NAT gap ms | restart returned / readyz / converged (s) | "
             "adopted / cold lines | keeper, sing-box, workers | counters reset / counting | diff lines | "
             "error lines from / during / to / stop | checks failed |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    table = {"runs": {}, "findings": {}}
    failed_any = False
    for key in order:
        r = runs[key]
        label = "%s -> %s" % key
        traffic = r.get("traffic") or r.get("traffic_end") or {}
        udp = traffic.get("udp-nat") or {}
        hot = r.get("hot_restart") or {}
        logs = r.get("log") or {}
        procs = r.get("processes") or {}
        checks = r.get("checks") or {}
        failed = [k for k, ok in checks.items() if not ok]
        failed_any = failed_any or bool(failed)
        lines.append("| %s | %s (%s) | %s / %s | %s / %s / %s | %s / %s | %s, %s, %s | %s / %s | %d | %s | %s |" % (
            label, udp.get("max_gap_ms"), udp.get("lost"),
            (traffic.get("stream-fwd") or {}).get("max_gap_ms"), (traffic.get("stream-nat") or {}).get("max_gap_ms"),
            hot.get("restart_returned_s"), hot.get("readyz_s"), hot.get("converged_s"),
            (logs.get("handover") or {}).get("adopted_count", 0) + (logs.get("to") or {}).get("adopted_count", 0),
            (logs.get("handover") or {}).get("cold_count", 0)
            + (logs.get("to") or {}).get("cold_count", 0),
            (procs.get("keeper") or {}).get("fate"), (procs.get("managed") or {}).get("fate"),
            (procs.get("worker") or {}).get("fate"),
            len((r.get("counters_handover") or {}).get("went_down") or {}),
            (r.get("counters_after") or {}).get("keep_counting"),
            len(r.get("diff") or []),
            " / ".join(str((logs.get(s) or {}).get("errors_count", "-")) for s in ("from", "handover", "to", "stop")),
            ", ".join(failed) or "none"))
        table["runs"][label] = {"checks": checks, "traffic": traffic, "hot_restart": {k: v for k, v in hot.items()
                                                                                    if k != "plugins"}}
        if ref is not None and key != ("go", "go"):
            table["findings"][label] = compare_with_reference(r, ref)
    lines.append("")
    for label, items in table["findings"].items():
        lines.append("%s against go -> go: %s" % (label, "no difference" if not items else "%d difference(s)" % len(items)))
        lines += ["  - " + x for x in items[:60]]
    text = "\n".join(lines)
    with open(RESULTS + "/handover-summary.md", "w") as f:
        f.write(text + "\n")
    with open(RESULTS + "/handover-summary.json", "w") as f:
        json.dump(table, f, indent=1)
    print(text)
    return 1 if failed_any or len(runs) == 0 else 0


# --- 5b: the release upgrade rehearsal --------------------------------------------

REL_INSTALL = "/opt/veer"
REL_UNIT = os.environ.get("AB_SHIM_UNIT", "veer-ab-rel")
REL_BPF = "/sys/fs/bpf/forward"
# Private tmpfs in the wrapper's mount namespace over everything deploy.sh
# writes outside the install (and /opt for /opt/forward): (path, mode, size).
REL_PRIVATE_DIRS = (("/opt", "0755", "400m"), ("/etc/systemd/system", "0755", "8m"), ("/etc/sysctl.d", "0755", "8m"),
                    ("/usr/local/bin", "0755", "8m"), ("/tmp", "1777", "128m"))
# The 5a plugin and kernel settings the harness sets after the first install.
REL_CONFIG_KEYS = ("plugins_enabled", "plugins_dataplane_enabled", "plugins_isolation", "plugins_min_sandbox_level",
                   "plugins_remote_install_enabled", "default_engine", "kernel_engine_order", "xdp_generic",
                   "kernel_tc_flow_cache")
SHIM_UNIT_FILE = "/etc/systemd/system/veer.service"
SHIM_PROPS = ("Delegate", "KillMode", "UMask", "Restart", "RestartSec", "LimitNOFILE", "LimitNPROC", "LimitMEMLOCK",
              "TasksMax", "TimeoutStopSec")
BOOTSTRAP_LINES = re.compile(r"热更新|hot|cold|插件|plugin|\[(替换|更新|保留|相同|重装|注意|不兼容)\]|失败|错误|"
                             r"ERROR|回滚|rollback|verdict|readyz|FAIL|WARN|已备份|SHA-256|部署完成|就绪", re.I)


def real_systemctl(*args, timeout=300):
    exe = next((p for p in ("/usr/bin/systemctl", "/bin/systemctl") if os.path.exists(p)), "systemctl")
    return subprocess.run([exe] + list(args), capture_output=True, text=True, timeout=timeout)


def shim_log(text):
    path = os.environ.get("AB_SHIM_LOG")
    if path:
        now = time.time()
        with open(path, "a") as f:
            f.write("%s.%03d %s\n" % (time.strftime("%H:%M:%S", time.localtime(now)), int(now * 1000) % 1000, text))


def parse_unit(path):
    """Environment= ({name: value}) and the other [Service] settings
    ({key: [values]}) of a unit file."""
    env, props, section = {}, {}, ""
    with open(path) as f:
        for raw in f:
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                section = line
                continue
            if section != "[Service]" or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key == "Environment":
                for item in shlex.split(value):
                    name, _, val = item.partition("=")
                    env[name] = val
            else:
                props.setdefault(key, []).append(value)
    return env, props


def shim_unit(anchor):
    """The unit deploy.sh wrote, as the transient unit runs it: its
    ExecStartPre= run here (inside the wrapper, as the unit's `+` would on a
    host), VEER_HOST_MOUNT_NAMESPACE naming the wrapper's mount namespace."""
    env, props = parse_unit(SHIM_UNIT_FILE)
    if "VEER_HOST_MOUNT_NAMESPACE" in env:
        env["VEER_HOST_MOUNT_NAMESPACE"] = "/proc/%s/ns/mnt" % anchor
    for pre in props.get("ExecStartPre", []):
        prefix = re.match(r"[-+@!:]*", pre).group(0)
        cmd = shlex.split(pre[len(prefix):])
        r = subprocess.run(cmd, env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
        shim_log("  ExecStartPre %s -> %d %s" % (" ".join(cmd), r.returncode, (r.stdout + r.stderr).strip()[:300]))
        if r.returncode != 0 and "-" not in prefix:
            return env, props, r.returncode
    return env, props, 0


def shim_definition(env, props):
    return json.dumps({"env": env, "props": {k: props.get(k) for k in SHIM_PROPS + ("ExecStart", "WorkingDirectory")}},
                      sort_keys=True)


def shim_create(unit, anchor, env, props):
    daemon_log = os.environ.get("AB_SHIM_DAEMON_LOG", "/dev/null")
    cmd = ["systemd-run", "--unit=" + unit, "--collect", "--quiet"]
    for key in SHIM_PROPS:
        for value in props.get(key, []):
            cmd += ["-p", "%s=%s" % (key, value)]
    cmd += ["-p", "StandardOutput=append:" + daemon_log, "-p", "StandardError=append:" + daemon_log]
    cmd += ["--setenv=%s=%s" % item for item in sorted(env.items())]
    workdir = (props.get("WorkingDirectory") or ["/"])[-1]
    cmd += ["nsenter", "--target=%s" % anchor, "--net", "--mount", "--wdns=" + workdir, "--"]
    cmd += shlex.split(props["ExecStart"][-1])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    shim_log("  systemd-run %s -> %d %s" % (" ".join(cmd[1:]), r.returncode, (r.stdout + r.stderr).strip()[:300]))
    return r.returncode


def shim_systemctl(args):
    """systemctl for deploy.sh in the rehearsal: the unit `veer` is the
    transient unit $AB_SHIM_UNIT (created from the unit file on the first
    start, then started, stopped and restarted as itself); other units
    (forward.service, veer-prepare.service) are inactive; enable, disable
    and daemon-reload are recorded only."""
    unit = os.environ.get("AB_SHIM_UNIT", "veer-ab-rel")
    anchor = os.environ.get("AB_ANCHOR_PID", "")
    words = [a for a in args if not a.startswith("-")]
    verb = words[0] if words else ""
    target = re.sub(r"\.service$", "", words[1]) if len(words) > 1 else ""
    detail = ""
    if verb in ("daemon-reload", "enable", "disable", "reset-failed", "mask", "unmask"):
        rc, detail = 0, "recorded only"
    elif target != "veer":
        rc = 3 if verb == "is-active" else 1 if verb == "is-failed" else 0
        detail = "not the veer unit"
    elif verb in ("is-active", "is-failed"):
        rc = real_systemctl(verb, "--quiet", unit).returncode
    elif verb == "stop":
        rc = real_systemctl("stop", unit).returncode
    elif verb in ("start", "restart"):
        env, props, rc = shim_unit(anchor)
        if rc == 0:
            definition = shim_definition(env, props)
            path = os.environ.get("AB_SHIM_DEF", "")
            loaded = real_systemctl("show", "-p", "LoadState", "--value", unit).stdout.strip() == "loaded"
            if loaded:
                try:
                    with open(path) as f:
                        previous = f.read()
                except OSError:
                    previous = ""
                if previous and previous != definition:
                    detail = "the unit file differs from the transient unit's definition: %s -> %s" % (previous, definition)
                rc = real_systemctl(verb, unit).returncode
            else:
                rc = shim_create(unit, anchor, env, props)
                detail = "created the transient unit"
                if path:
                    with open(path, "w") as f:
                        f.write(definition)
    else:
        rc, detail = 1, "unsupported by the shim"
    shim_log("systemctl %s -> %d%s" % (" ".join(args), rc, "; " + detail if detail else ""))
    return rc


class ReadyWatch(threading.Thread):
    """/readyz every 100 ms: each change of its status, with the time."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop_flag = threading.Event()
        self.changes = []

    def run(self):
        last = None
        while not self.stop_flag.is_set():
            code, _ = quick("GET", "/readyz", timeout=1)
            if code != last:
                self.changes.append([round(time.time(), 3), code])
                last = code
            self.stop_flag.wait(0.1)

    def finish(self, t0):
        self.stop_flag.set()
        if self.ident is not None:
            self.join(timeout=5)
        timeline =[[round(t - t0, 3), code] for t, code in self.changes]
        down = None
        for i, (t, code) in enumerate(timeline):
            if code != 200 and i > 0:
                back = next((u for u, c in timeline[i:] if c == 200), None)
                down = None if back is None else round(back - t, 3)
                break
        return {"timeline": timeline[:40], "unready_s": down}


def rel_env(**extra):
    """The environment of bootstrap.sh in the rehearsal: the shim first on
    PATH, release mode from a file:// mirror, no system package installs."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VEER_", "FORWARD_", "WEB_", "PLUGIN_"))}
    env.update({"PATH": RUN + "/shim:" + env.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
                "AB_SHIM_UNIT": REL_UNIT, "AB_ANCHOR_PID": str(os.getpid()), "AB_SHIM_LOG": RUN + "/shim.log",
                "AB_SHIM_DAEMON_LOG": RUN + "/veer.log", "AB_SHIM_DEF": RUN + "/shim-unit.json",
                "VEER_INSTALL_MODE": "release", "VEER_REPO_URL": "file:///nonexistent", "VEER_SKIP_DEPS": "1",
                "VEER_BUILD_KERNEL_MODULE": "0", "VEER_INSTALL_KERNEL_MODULE": "0"})
    env.update(extra)
    return env


def run_bootstrap(script, label, env):
    env = dict(env, VEER_WORKDIR="%s/bootstrap-%s" % (AB, label))
    t0 = time.time()
    try:
        proc = subprocess.run(["bash", script], cwd=AB, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, text=True, timeout=1200)
        rc, text = proc.returncode, proc.stdout
    except subprocess.TimeoutExpired as err:
        rc, text = -1, (err.stdout or b"").decode(errors="replace") if isinstance(err.stdout, bytes) else (err.stdout or "")
    seconds = round(time.time() - t0, 1)
    with open("%s/rel-%s-bootstrap.log" % (RESULTS, label), "w") as f:
        f.write(text)
    shutil.rmtree(env["VEER_WORKDIR"], ignore_errors=True)
    clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
    lines = [line.rstrip() for line in clean.splitlines() if BOOTSTRAP_LINES.search(line)]
    verdict = next((m.group(1) for m in (re.match(r"\s*verdict:\s*([a-z]+)", line) for line in clean.splitlines()) if m),
                   None)
    return {"rc": rc, "seconds": seconds, "check_verdict": verdict, "lines": lines[:80],
            "hot_updated": "服务已热更新并通过 readyz 检查" in clean, "tail": clean.strip().splitlines()[-3:]}


def plugin_digests(root):
    """Per plugin directory: its manifest version and a digest of its files."""
    import hashlib  # noqa: E402
    out = {}
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return out
    for name in entries:
        path = os.path.join(root, name)
        if name.startswith(".") or not os.path.isdir(path):
            continue
        digest = hashlib.sha256()
        for current, dirs, files in os.walk(path):
            dirs.sort()
            for file in sorted(files):
                full = os.path.join(current, file)
                digest.update(os.path.relpath(full, path).encode() + b"\0")
                try:
                    with open(full, "rb") as f:
                        digest.update(hashlib.sha256(f.read()).digest())
                except OSError:
                    digest.update(b"?")
        try:
            with open(os.path.join(path, "plugin.json")) as f:
                version = json.load(f).get("version")
        except (OSError, ValueError):
            version = None
        out[name] = {"version": version, "digest": digest.hexdigest()[:16]}
    return out


def config_view(path):
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: ("<set>" if v else "<empty>") if re.search(r"token|secret|password", k) else v for k, v in cfg.items()}


def dict_changes(a, b):
    return {k: [a.get(k), b.get(k)] for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


def rel_step(label, script, env, topo, service, previous, report):
    """One bootstrap.sh run on the running install, then the checks."""
    log_path = RUN + "/veer.log"
    step = {"label": label}
    digests0, config0 = plugin_digests(REL_INSTALL + "/plugins"), config_view(REL_INSTALL + "/config.json")
    offset, shim_offset = log_size(log_path), log_size(RUN + "/shim.log")
    watch = ReadyWatch()
    watch.start()
    t0 = time.time()
    log(label, "bootstrap.sh", script)
    step["bootstrap"] = run_bootstrap(script, label, env)
    step["readyz"] = watch.finish(t0)
    step["version"] = version_line(REL_INSTALL + "/veer")
    log(label, "bootstrap rc", step["bootstrap"]["rc"], "in", step["bootstrap"]["seconds"], "s; verdict",
        step["bootstrap"]["check_verdict"], "; now", step["version"], "; readyz", step["readyz"])
    try:
        service.attach()
        step["plugins_active_s"], step["plugins"] = wait_plugins(t0, timeout=round(time.time() - t0) + 180)
    except RuntimeError as err:
        step["plugins_error"] = str(err)
    conv_s, checks = wait_converged(topo, 150)
    step["converged_s"] = None if conv_s is None else round(time.time() - t0, 2)
    step["checks_converge"] = checks
    time.sleep(HO_AFTER)
    after = snapshot(service, "%s/snap-rel-%s-after.json" % (RESULTS, label), pins=REL_BPF, resources=RESOURCE_KINDS,
                     unit=REL_UNIT)
    time.sleep(HO_COUNT)
    step["probe_7081"] = topo.probe("abx", "192.0.2.1", 7081, timeout=2)
    later = snapshot(service, "%s/snap-rel-%s-later.json" % (RESULTS, label), pins=REL_BPF, resources=RESOURCE_KINDS,
                     unit=REL_UNIT)
    step["traffic"] = traffic_check(window=(t0, time.time()))
    step["log"] = scan_segment(log_path, offset, None)
    try:
        with open(RUN + "/shim.log", "rb") as f:
            f.seek(shim_offset)
            step["shim_calls"] = f.read().decode(errors="replace").splitlines()[:60]
    except OSError:
        step["shim_calls"] = []
    digests1 = plugin_digests(REL_INSTALL + "/plugins")
    step["plugin_dirs"] = {name: "replaced" if digests0.get(name) != digests1.get(name) else "kept"
                           for name in sorted(set(digests0) | set(digests1))}
    step["plugin_versions"] = {name: [(digests0.get(name) or {}).get("version"), (digests1.get(name) or {}).get("version")]
                               for name in sorted(set(digests0) | set(digests1))}
    step["config_changes"] = dict_changes(config0, config_view(REL_INSTALL + "/config.json"))
    step["install_files"] = sorted(os.listdir(REL_INSTALL))
    step["processes"] = process_fate(previous, after)
    step["counters_handover"] = counter_change(previous, after)
    step["counters_after"] = counter_change(after, later)
    step["diff"] = state_diff(previous, after)
    step["checks"] = rel_checks(step)
    failed = [k for k, ok in step["checks"].items() if not ok]
    log(label, "plugins", step["plugin_dirs"], "processes",
        {k: v.get("fate") if isinstance(v, dict) else v for k, v in step["processes"].items()})
    log(label, "diff", len(step["diff"]), step["diff"][:20])
    log(label, "checks:", "all %d passed" % len(step["checks"]) if not failed else "FAILED %s" % failed)
    report["steps"].append(step)
    return later


def rel_checks(step):
    boot = step.get("bootstrap") or {}
    checks = {"bootstrap exit 0": boot.get("rc") == 0,
              "deploy: hot updated and ready": bool(boot.get("hot_updated")),
              "hot-restart check: hot": boot.get("check_verdict") == "hot",
              "plugins active": "plugins_error" not in step,
              "converged": step.get("converged_s") is not None}
    traffic = step.get("traffic") or {}
    for name in TRAFFIC:
        s = traffic.get(name) or {}
        checks["%s alive, no reset" % name] = bool(s.get("alive"))
        checks["%s no stall over 1 s in this step" % name] = (s.get("window_gap_ms") or 0) <= 1000
    checks["udp NAT mapping kept (one peer)"] = len(traffic.get("udp_peers") or []) == 1
    lines = step.get("log") or {}
    checks["tc maps adopted"] = any("adopting pinned tc maps" in line for line in lines.get("adopted") or [])
    checks["no cold restart"] = not lines.get("cold")
    checks["no panic"] = not lines.get("panic")
    checks["no error line"] = not lines.get("errors")
    checks["counters not reset"] = bool(step.get("counters_handover")) and not step["counters_handover"].get("went_down")
    checks["counters keep counting"] = bool((step.get("counters_after") or {}).get("keep_counting"))
    procs = step.get("processes") or {}
    for role in ("keeper", "managed"):
        checks["%s kept" % role] = (procs.get(role) or {}).get("fate") == "kept"
    return checks


def rehearsal():
    """5b part 2 (docs/riir/phase5.md §7): v0.4.2 -> the Rust candidate ->
    v0.4.2 with bootstrap.sh's release mode and the packages' deploy.sh."""
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    fresh_run_dir()
    os.makedirs(RUN + "/shim")
    with open(RUN + "/shim/systemctl", "w") as f:
        f.write('#!/bin/sh\nexec python3 -I %s shim-systemctl "$@"\n' % shlex.quote(SELF))
    os.chmod(RUN + "/shim/systemctl", 0o755)
    for path in ("/bootstrap-v042.sh", "/bootstrap.sh", "/rel-v042/sha256sums.txt", "/rel-v042/veer-linux-amd64.tar.gz",
                 "/rel-rust/sha256sums.txt", "/rel-rust/veer-linux-amd64.tar.gz", "/plugins/vpn_core/plugin.json"):
        if not os.path.exists(AB + path):
            raise SystemExit("rehearsal: missing %s%s" % (AB, path))
    keys = wg_keys()
    report = {"mode": "rehearsal", "errors": [], "kernel": os.uname().release, "steps": [], "exits": EXITS,
              "singbox": bool(SINGBOX), "params": {"settle_s": HO_SETTLE, "after_s": HO_AFTER, "count_s": HO_COUNT}}
    topo = Topology(keys)
    service = Service("rel", "x")
    service.unit = REL_UNIT
    stop = RUN + "/stop-streams"
    log_path = RUN + "/veer.log"
    mounted = []
    snaps = {}
    try:
        for path, mode, size in REL_PRIVATE_DIRS:
            sh("mount", "-t", "tmpfs", "-o", "mode=%s,size=%s" % (mode, size), "ab-rel", path)
            mounted.append(path)
        topo.up()
        topo.udp_server()

        # 1. v0.4.2 from scratch, its own bootstrap.sh, with the bundled plugins
        env = rel_env(VEER_VERSION="v0.4.2", VEER_RELEASE_BASE_URL="file://%s/rel-v042" % AB, VEER_INSTALL_PLUGINS="1",
                      WEB_PORT=str(PORT), WEB_TOKEN=TOKEN, PLUGIN_ADMIN_TOKEN=ADMIN, WEB_TLS="false",
                      WEB_AUTH_REALMS="token")
        log("1-install-v042: bootstrap.sh of v0.4.2")
        report["install"] = run_bootstrap(AB + "/bootstrap-v042.sh", "1-install-v042", env)
        log("1-install-v042: rc", report["install"]["rc"], "in", report["install"]["seconds"], "s", report["install"]["tail"])
        if report["install"]["rc"] != 0:
            raise RuntimeError("the v0.4.2 install failed: %s" % report["install"]["tail"])
        report["installed"] = {"version": version_line(REL_INSTALL + "/veer"),
                               "plugins": plugin_digests(REL_INSTALL + "/plugins")}

        # 2. setup: the 5a settings, vpn_core next to the bundle, one (cold) restart
        with open(REL_INSTALL + "/config.json") as f:
            cfg = json.load(f)
        for key in REL_CONFIG_KEYS:
            cfg[key] = CONFIG[key]
        cfg["experimental_features"] = dict(cfg.get("experimental_features") or {}, **CONFIG["experimental_features"])
        with open(REL_INSTALL + "/config.json", "w") as f:
            json.dump(cfg, f, indent=2)
        shutil.copytree(AB + "/plugins/vpn_core", REL_INSTALL + "/plugins/vpn_core", symlinks=True)
        t0 = time.time()
        rc = subprocess.run([RUN + "/shim/systemctl", "restart", "veer"], env=rel_env(), timeout=300).returncode
        if rc != 0:
            raise RuntimeError("setup restart: rc %d" % rc)
        service.attach()
        wait_ready(t0, service, log_path)
        installed = sorted(p for p in plugin_view() if p != "veer_core")
        plugins_s, plugins = wait_plugins(t0, enable=True, ids=PLUGINS, enable_ids=installed)
        report["setup"] = {"plugins_active_s": plugins_s, "plugins": plugins, "configure_s": configure(keys)}
        report["setup"]["converge"] = converge(topo, t0)
        log("2-setup: plugins", plugins, "converged", report["setup"]["converge"])
        start_traffic(topo, stop)
        time.sleep(HO_SETTLE)
        report["traffic_start"] = traffic_check()
        snaps["v042"] = snapshot(service, RESULTS + "/snap-rel-0-v042.json", pins=REL_BPF, resources=RESOURCE_KINDS,
                                 unit=REL_UNIT)

        # 3. upgrade to the candidate, 4. roll back to v0.4.2: the candidate's bootstrap.sh both times
        snaps["rust"] = rel_step("2-upgrade-rust", AB + "/bootstrap.sh",
                                 rel_env(VEER_RELEASE_BASE_URL="file://%s/rel-rust" % AB), topo, service,
                                 snaps["v042"], report)
        snaps["back"] = rel_step("3-rollback-v042", AB + "/bootstrap.sh",
                                 rel_env(VEER_VERSION="v0.4.2", VEER_RELEASE_BASE_URL="file://%s/rel-v042" % AB),
                                 topo, service, snaps["rust"], report)
        report["diff_first_last"] = state_diff(snaps["v042"], snaps["back"])
        log("v0.4.2 before -> v0.4.2 after the round trip: diff", len(report["diff_first_last"]),
            report["diff_first_last"][:20])
    except Exception as err:  # noqa: BLE001 - recorded, then the run fails
        report["errors"].append("%s: %s" % (type(err).__name__, err))
        log("rehearsal FAILED:", err)
    finally:
        open(stop, "w").close()
        time.sleep(1.5)
        report["traffic_end"] = traffic_check()
        API.close()
        for marker in (REL_INSTALL + "/.hot-restart-kernel", REL_INSTALL + "/.hot-restart-kernel.skip-stats"):
            if os.path.exists(marker):
                os.remove(marker)
                report["errors"].append("a hot restart marker was left: %s" % marker)
        if real_systemctl("show", "-p", "LoadState", "--value", REL_UNIT).stdout.strip() == "loaded":
            report["stop_s"], report["left_after_stop"] = service.stop()
        topo.down()
        report["log"] = scan_log(log_path)
        save_log(log_path, RESULTS + "/rehearsal-veer.log.gz")
        try:
            shutil.copy(RUN + "/shim.log", RESULTS + "/rehearsal-shim.log")
        except OSError:
            pass
        report["opt_after"] = listing("/opt")[:80]
        for path in reversed(mounted):
            sh("umount", path, check=False)
            if os.path.ismount(path):
                sh("umount", "-l", path, check=False)
        report["checks_failed"] = {s["label"]: [k for k, ok in s["checks"].items() if not ok] for s in report["steps"]}
        with open(RESULTS + "/rehearsal.json", "w") as f:
            json.dump(report, f, indent=1, ensure_ascii=False)
        log("rehearsal:", "errors %s" % report["errors"] if report["errors"] else "completed",
            "checks failed", report["checks_failed"])
        shutil.rmtree(RUN, ignore_errors=True)
    return 1 if report["errors"] or any(report["checks_failed"].values()) else 0


# --- 5e: functional comparison: raw API and CLI outputs, the WebUI hold -------------

DUMP_SETTLE = int(os.environ.get("AB_DUMP_SETTLE", "20"))
# The WebUI smoke (ab_webui_smoke.cjs) runs on the Windows host against the
# daemon of the runs named in AB_UI_TAGS ("go-1 rust-1"): the run starts a
# relay from a Unix socket to the daemon's 127.0.0.1:18080 inside the
# wrapper's namespace, writes $AB_STAGE/ui-ready-<version>-<tag> (the
# socket's path; ssh -L forwards a local port to it) and waits up to
# AB_UI_WAIT s for $AB_STAGE/ui-done-<version>-<tag>.
UI_WAIT = int(os.environ.get("AB_UI_WAIT", "0"))
UI_TAGS = os.environ.get("AB_UI_TAGS", "go-1 rust-1").split()
STAGE = os.environ.get("AB_STAGE", "")
# The GETs the WebUI makes (core panel, plugin manager; the CLI reads no
# route), with the token and the plugin admin header; the plugin routes come
# from the catalog.
DUMP_GET = (
    "/healthz", "/readyz", "/api/auth/session", "/api/interfaces", "/api/host-network", "/api/tags",
    "/api/rules", "/api/rules/stats", "/api/rules/stats?page=1&page_size=20", "/api/sites", "/api/sites/stats",
    "/api/ranges", "/api/ranges/stats", "/api/ranges/stats?page=1&page_size=20", "/api/egress-nats",
    "/api/egress-nats/stats", "/api/egress-nats/stats?page=1&page_size=20", "/api/stats/current-conns",
    "/api/managed-networks", "/api/managed-networks/runtime-status", "/api/managed-network-reservations",
    "/api/managed-network-reservation-candidates", "/api/ipv6-assignments", "/api/workers", "/api/kernel/runtime",
    "/api/plugins", "/api/plugin-sdk-contract", "/api/plugin-admin/status", "/api/plugin-packages/provenance",
    "/api/plugin-packages/probations", "/api/plugin-packages/probation-groups", "/api/plugin-trust",
    "/api/plugin-repositories", "/api/plugin-repositories/catalog", "/api/plugin-repositories/updates",
    "/api/plugin-repository-policies", "/api/plugin-audit", "/api/plugin-audit?limit=50",
    "/api/plugin-event-dead-letters", "/api/plugin-event-dead-letters?limit=100", "/api/plugin-secrets", "/metrics",
)
# The same routes with less authentication: what a browser without a
# session, or the panel without the plugin admin token, sees.
DUMP_OTHER_AUTH = (("/healthz", "none"), ("/readyz", "none"), ("/api/auth/session", "none"),
                   ("/api/auth/session", "token"), ("/api/plugin-admin/status", "token"), ("/api/rules", "none"),
                   ("/metrics", "none"), ("/api/plugins/firewall/state", "none"))
# Probes of the intended deviations (RIIR.md §5.1) and of the 404 paths.
DUMP_PROBES = (("GET", "/debug/pprof/", "admin"), ("GET", "/debug/pprof/heap?debug=1", "admin"),
               ("GET", "/debug/pprof/", "none"), ("GET", "/js/", "none"), ("GET", "/index.html", "none"),
               ("POST", "/", "none"), ("GET", "/nonexistent.js", "none"), ("GET", "/api/nonexistent", "admin"),
               ("GET", "/api/plugins/nonexistent/state", "admin"))
# src/href, and a plugin page's host.assets.script('x.js') / .style('x.css').
REF_RE = re.compile(r"""(?:(?:src|href)\s*=\s*|assets\.(?:script|style)\(\s*)["']([^"']+)["']""", re.I)
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]+)["']?\s*\)""", re.I)


def raw_call(method, path, auth="admin", payload=None, timeout=60):
    """One request on its own connection, nothing interpreted: (status,
    headers as [name, value] in order, body bytes, ms)."""
    headers = {}
    if auth in ("token", "admin"):
        headers["Authorization"] = "Bearer " + TOKEN
    if auth == "admin":
        headers["X-Veer-Plugin-Admin"] = ADMIN
    body = None
    if payload is not None:
        body = json.dumps(payload)
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    t0 = time.perf_counter()
    try:
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        data = response.read()
        return response.status, [[k.lower(), v] for k, v in response.getheaders()], data, \
            round((time.perf_counter() - t0) * 1000, 2)
    except (OSError, http.client.HTTPException) as err:
        return 0, [], ("%s: %s" % (type(err).__name__, err)).encode(), round((time.perf_counter() - t0) * 1000, 2)
    finally:
        conn.close()


def dump_call(method, path, auth="admin", payload=None, group=""):
    status, headers, data, ms = raw_call(method, path, auth, payload)
    entry_id = "%s %s" % (method, path)
    if payload is not None:
        entry_id += " " + json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if auth != "admin":
        entry_id += " [%s]" % auth
    item = {"id": entry_id, "group": group, "method": method, "path": path, "auth": auth, "payload": payload,
            "status": status, "headers": headers, "bytes": len(data), "ms": ms,
            "sha256": hashlib.sha256(data).hexdigest()}
    try:
        item["body"] = data.decode("utf-8")
    except UnicodeDecodeError:
        item["body"] = None  # binary (fonts): compared by sha256
    return item


def body_json(item):
    try:
        return json.loads(item.get("body") or "")
    except (TypeError, ValueError):
        return None


def local_refs(page, text, css=False):
    """The same-origin paths an HTML page (src/href) or a stylesheet (url())
    loads, resolved against the page's path."""
    import urllib.parse
    out = []
    for ref in (CSS_URL_RE if css else REF_RE).findall(text or ""):
        ref = ref.strip()
        if not ref or ref.startswith(("#", "data:", "http:", "https:", "mailto:", "javascript:", "//", "blob:")):
            continue
        url = urllib.parse.urlsplit(urllib.parse.urljoin("http://veer" + page, ref))
        out.append(url.path + ("?" + url.query if url.query else ""))
    return out


def query_payloads(plugin, action, keys):
    """The payloads of a plugin's read-only (runtime_query) actions, as the
    plugin pages send them; keys: the record keys per (plugin, resource)."""
    profiles = keys.get((plugin, "profiles"), [])
    table = {
        ("firewall", "bans"): [{"limit": 100}],
        ("firewall", "events"): [{"limit": 100}],
        ("firewall", "set_list"): [{"set": k, "limit": 256} for k in keys.get(("firewall", "sets"), [])],
        ("lan_core", "traffic_stats"): [{"profile_key": k} for k in profiles] or [{"profile_key": "default"}],
        ("vpn_core", "inspect"): [{"key": k} for k in profiles],
        ("vpn_core", "core_form"): [{"key": k} for k in profiles],
        ("vpn_core", "core_logs"): [{"key": k} for k in profiles],
        ("vpn_core", "core_status"): [{"driver": "sing_box"}, {"driver": "mihomo"}],
    }
    return table.get((plugin, action), [{}])


def api_dump():
    """Every read-only route the WebUI and the CLI use, raw (dump_call)."""
    entries = []
    seen = set()

    def add(method, path, auth="admin", payload=None, group=""):
        key = (method, path, auth, json.dumps(payload, sort_keys=True))
        if key in seen:
            return None
        seen.add(key)
        item = dump_call(method, path, auth, payload, group)
        entries.append(item)
        location = dict(item["headers"]).get("location")
        if method == "GET" and 300 <= item["status"] < 400 and location:
            # As a browser follows it (a plugin page's entry/index.html -> ./).
            import urllib.parse
            target = urllib.parse.urlsplit(urllib.parse.urljoin("http://veer" + path, location))
            followed = add("GET", target.path + ("?" + target.query if target.query else ""), auth, None, group)
            return followed or item
        return item

    for path in DUMP_GET:
        add("GET", path, group="core")
    for path, auth in DUMP_OTHER_AUTH:
        add("GET", path, auth, group="auth")
    catalog = body_json(next(e for e in entries if e["id"] == "GET /api/plugins")) or {}
    for plugin in sorted(catalog.get("plugins") or [], key=lambda p: p.get("id") or ""):
        pid = plugin.get("id")
        if not pid or plugin.get("builtin"):
            continue
        group = "plugin " + pid
        add("GET", "/api/plugins/%s/state" % pid, group=group)
        add("GET", "/api/plugins/%s/logs?limit=200" % pid, group=group)
        add("GET", "/api/plugin-packages/history?plugin_id=" + pid, group=group)
        add("GET", "/api/plugin-packages/probations?plugin_id=" + pid, group=group)
        keys = {}
        for resource in sorted(plugin.get("resources") or [], key=lambda r: r.get("id") or ""):
            rid, methods = resource.get("id"), resource.get("methods") or []
            if "list" not in methods:
                continue
            listed = add("GET", "/api/plugins/%s/resources/%s" % (pid, rid), group=group)
            body = body_json(listed) if listed else None
            records = body.get("records") if isinstance(body, dict) else body if isinstance(body, list) else []
            keys[(pid, rid)] = [r.get("key") for r in records or [] if isinstance(r, dict) and r.get("key")]
            if "get" in methods:
                for key in keys[(pid, rid)]:
                    add("GET", "/api/plugins/%s/resources/%s/%s" % (pid, rid, key), group=group)
        base, entry = plugin.get("asset_base_path"), (plugin.get("ui") or {}).get("entry")
        if base and entry:
            page = add("GET", base + entry, group=group + " assets")
            for ref in local_refs(base + entry, (page or {}).get("body")):
                if ref.startswith(base):
                    add("GET", ref, group=group + " assets")
        for action in sorted(plugin.get("actions") or [], key=lambda a: a.get("id") or ""):
            if action.get("runtime_update") != "runtime_query":
                continue
            for payload in query_payloads(pid, action.get("id"), keys):
                add("POST", "/api/plugins/%s/actions/%s" % (pid, action["id"]), payload={"payload": payload},
                    group=group + " actions")
    # The panel's own files, as a browser without a session loads them.
    index = add("GET", "/", "none", group="static")
    for ref in local_refs("/", (index or {}).get("body")):
        item = add("GET", ref, "none", group="static")
        if item and ref.split("?")[0].endswith(".css"):
            for sub in local_refs(ref.split("?")[0], item.get("body"), css=True):
                add("GET", sub, "none", group="static")
    for method, path, auth in DUMP_PROBES:
        add(method, path, auth, group="probe")
    return entries


def cli_install_commands():
    """The CLI commands deploy.sh, bootstrap.sh and the docs run against an
    install (with the daemon running, then stopped)."""
    cfg = INSTALL + "/config.json"
    return [["hot-restart", "check", "--json", "--install-dir", INSTALL],
            ["hot-restart", "check", "--install-dir", INSTALL],
            ["plugin", "preflight", "--json", "--install-dir", INSTALL, "--config", cfg],
            ["plugin", "preflight", "--install-dir", INSTALL, "--config", cfg],
            ["kfuncs", "status", "--json", "--install-dir", INSTALL],
            ["kfuncs", "status", "--install-dir", INSTALL],
            ["tls", "fingerprint", "--json", "--install-dir", INSTALL],
            ["tls", "fingerprint", "--install-dir", INSTALL],
            ["plugin", "restore", "--status", "--database", INSTALL + "/forward.db", "--plugins-dir", INSTALL + "/plugins"]]


def cli_static_commands():
    """Version, help, every subcommand's -h, the usage errors, and the
    read-only plugin developer commands on the installed plugins."""
    out = [["version"], ["version", "--json"], ["version", "-h"], ["help"], ["-h"], ["bogus"],
           ["plugin"], ["plugin", "help"], ["plugin", "bogus"], ["kfuncs"], ["kfuncs", "help"], ["kfuncs", "bogus"],
           ["hot-restart"], ["hot-restart", "help"], ["hot-restart", "bogus"], ["tls"], ["tls", "help"],
           ["tls", "bogus"], ["plugin", "repository"], ["plugin", "repository", "help"]]
    for sub in ("init", "lint", "test", "contract", "build", "pack", "backup", "restore", "keygen", "sign", "verify",
                "preflight"):
        out.append(["plugin", sub, "-h"])
    for sub in ("init", "add", "revoke", "publish", "rotate-key", "status"):
        out.append(["plugin", "repository", sub, "-h"])
    out += [["kfuncs", "status", "-h"], ["kfuncs", "build", "-h"], ["hot-restart", "check", "-h"],
            ["tls", "fingerprint", "-h"], ["tls", "regenerate", "-h"], ["plugin", "contract"]]
    for pid in PLUGINS:
        source = INSTALL + "/plugins/" + pid
        out += [["plugin", "lint", "--source", source], ["plugin", "lint", "--source", source, "--format", "text"],
                ["plugin", "test", "--source", source]]
    return out


def cli_dump(phase, commands):
    """Runs the install's binary (the version under test) per command, in an
    empty working directory, with the daemon's state directories."""
    cwd = RUN + "/cli-cwd"
    os.makedirs(cwd, exist_ok=True)
    env = dict(os.environ, VEER_BPF_STATE_DIR=BPF_STATE, VEER_RUNTIME_STATE_DIR=RUN + "/state",
               VEER_HOT_RESTART_MARKER=RUN + "/hot-restart.marker", TMPDIR=RUN + "/tmp")
    out = []
    for args in commands:
        t0 = time.perf_counter()
        item = {"id": "%s: veer %s" % (phase, " ".join(args)), "phase": phase, "args": args}
        try:
            r = subprocess.run([INSTALL + "/veer"] + args, capture_output=True, timeout=60, cwd=cwd, env=env)
            item.update({"rc": r.returncode, "stdout": r.stdout.decode(errors="replace"),
                         "stderr": r.stderr.decode(errors="replace")})
        except (OSError, subprocess.TimeoutExpired) as err:
            item.update({"rc": None, "error": "%s: %s" % (type(err).__name__, err)})
        item["ms"] = round((time.perf_counter() - t0) * 1000, 1)
        out.append(item)
    return out


def offer_webui(version, tag, service):
    """The WebUI hold: a relay from a Unix socket to the daemon (socat, in
    this namespace), announced in the stage directory; waits until the local
    smoke writes its done file (its summary) or AB_UI_WAIT s pass."""
    label = "%s-%s" % (version, tag)
    if UI_WAIT <= 0 or label not in UI_TAGS or not STAGE:
        return None
    sock = RUN + "/ui.sock"
    ready, done = "%s/ui-ready-%s" % (STAGE, label), "%s/ui-done-%s" % (STAGE, label)
    for path in (sock, ready, done):
        if os.path.exists(path):
            os.remove(path)
    relay = subprocess.Popen(["socat", "UNIX-LISTEN:%s,fork,mode=600" % sock, "TCP:127.0.0.1:%d" % PORT],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
    out = {"label": label, "offered_at": round(time.time(), 3)}
    try:
        deadline = time.time() + 10
        while not os.path.exists(sock) and time.time() < deadline:
            time.sleep(0.1)
        if not os.path.exists(sock):
            raise RuntimeError("the WebUI relay did not create %s" % sock)
        with open(ready + ".tmp", "w") as f:
            json.dump({"socket": sock, "version": version, "tag": tag, "port": PORT}, f)
        os.replace(ready + ".tmp", ready)
        log("webui: %s offered on %s; waiting up to %d s for %s" % (label, sock, UI_WAIT, done))
        deadline = time.time() + UI_WAIT
        while time.time() < deadline and not os.path.exists(done):
            if not service.active():
                raise RuntimeError("the daemon stopped while the WebUI smoke ran")
            time.sleep(2)
        out["waited_s"] = round(time.time() - out["offered_at"], 1)
        if os.path.exists(done):
            with open(done, errors="replace") as f:
                out["done"] = f.read()[:4000]
        else:
            out["timeout"] = True
        log("webui: %s %s after %s s" % (label, "done" if "done" in out else "TIMED OUT", out["waited_s"]))
    finally:
        try:
            os.killpg(relay.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            relay.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(relay.pid, signal.SIGKILL)
        for path in (ready, done, sock):
            if os.path.exists(path):
                os.remove(path)
    return out


def health_evidence(name, http_log, capture):
    """The health probes so far: each request's head as the server got it,
    and the packet trace (tcpdump text, results/dump-NAME-health.txt)."""
    out = {"requests": []}
    try:
        with open(http_log) as f:
            out["requests"] = [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError):
        pass
    if capture is not None:
        capture.terminate()
        try:
            capture.wait(timeout=10)
        except subprocess.TimeoutExpired:
            capture.kill()
        trace = "%s/dump-%s-health.txt" % (RESULTS, name)
        # Read in abx: a capture on "any" names interfaces by ifindex, which
        # only abx resolves to its own links.
        text = ns("abx", "tcpdump", "-nn", "-tt", "-r", RUN + "/abx.pcap", check=False)
        with open(trace, "w") as f:
            f.write(text + "\n")
        out["trace"] = os.path.basename(trace)
        out["trace_read_in"] = "abx"
        out["trace_packets"] = len(text.splitlines())
    return out


def apidump(version, tag):
    """5e: VERSION on a fresh copy of the prepared install, converged; then
    the raw answers of every read-only API route (results/apidump-*.json),
    the CLI with the daemon running, the WebUI hold, the CLI with the daemon
    stopped and the static CLI (results/clidump-*.json). ab_apicompare.py
    normalizes and compares them."""
    refuse_host_namespace()
    os.makedirs(RESULTS, exist_ok=True)
    keys = load_keys()
    fresh_run_dir()
    sh("tar", "-xzf", AB + "/install.tgz", "-C", INSTALL)
    shutil.copy2(AB + "/bin/%s/veer" % version, INSTALL + "/veer")
    name = "%s-%s" % (version, tag)
    log_path = RUN + "/veer.log"
    meta = {"version": version, "tag": tag, "binary": version_line(INSTALL + "/veer"), "kernel": os.uname().release,
            "errors": [], "params": {"exits": EXITS, "singbox": bool(SINGBOX), "settle_s": DUMP_SETTLE}}
    http_log = RUN + "/http.jsonl"
    topo = Topology(keys, http_log=http_log)
    service = Service(version, "d" + tag)
    started = False
    entries, cli = [], []
    capture = None
    try:
        topo.up()
        # The health checks' traffic as the outside sees it (inner TCP on
        # each WireGuard peer and through sing-box's direct outbound).
        capture = topo.spawn("abx", ["tcpdump", "-i", "any", "-nn", "-U", "-s", "256", "-w", RUN + "/abx.pcap",
                                     "tcp port 8080"])
        t0 = time.time()
        service.start(log_path)
        started = True
        meta["readyz_s"] = wait_ready(t0, service, log_path)
        meta["plugins_active_s"], _ = wait_plugins(t0)
        service.main_pid()
        meta["converge"] = converge(topo, t0)
        log(name, "ready after", meta["readyz_s"], "s; converged", meta["converge"].get("since_start_s"), "s")
        time.sleep(DUMP_SETTLE)
        meta["dump_started"] = round(time.time(), 3)
        entries = api_dump()
        meta["dump_s"] = round(time.time() - meta["dump_started"], 2)
        log(name, "api dump:", len(entries), "requests in", meta["dump_s"], "s;",
            sum(1 for e in entries if 200 <= e["status"] < 300), "answered 2xx")
        cli += cli_dump("running", cli_install_commands())
        meta["health"] = health_evidence(name, http_log, capture)
        capture = None
        meta["webui"] = offer_webui(version, tag, service)
    except Exception as err:  # noqa: BLE001 - recorded, then the run fails
        meta["errors"].append("%s: %s" % (type(err).__name__, err))
        log(name, "FAILED:", err)
    finally:
        API.close()
        if capture is not None and capture.poll() is None:
            capture.terminate()
        if started:
            meta["stop_s"], meta["left_after_stop"] = service.stop()
            cli += cli_dump("stopped", cli_install_commands())
        try:
            cli += cli_dump("static", cli_static_commands())
        except Exception as err:  # noqa: BLE001
            meta["errors"].append("static CLI: %s: %s" % (type(err).__name__, err))
        topo.down()
        save_log(log_path, "%s/dump-%s-veer.log.gz" % (RESULTS, name))
        meta["log"] = scan_log(log_path)
        with open("%s/apidump-%s.json" % (RESULTS, name), "w") as f:
            json.dump(dict(meta, entries=entries), f, indent=1)
        with open("%s/clidump-%s.json" % (RESULTS, name), "w") as f:
            json.dump(dict(meta, entries=cli), f, indent=1)
        log(name, "stop", meta.get("stop_s"), "left", meta.get("left_after_stop"), "cli", len(cli), "commands;",
            "log errors", meta["log"]["error_count"], "panics", len(meta["log"]["panic"]))
        shutil.rmtree(RUN, ignore_errors=True)
    return 1 if meta["errors"] else 0


# --- summary ------------------------------------------------------------------

def dig(data, path):
    for part in path:
        if not isinstance(data, dict) or part not in data:
            return None
        data = data[part]
    return data if isinstance(data, (int, float)) and not isinstance(data, bool) else None


def measures():
    rows = [("cold start: readyz (s)", ("cold_start", "readyz_s")),
            ("cold start: plugins active (s)", ("cold_start", "plugins_active_s")),
            ("idle CPU: service cgroup (% core)", ("idle", "cpu_pct"))]
    for role in ("daemon", "worker", "keeper", "managed"):
        rows.append(("idle CPU: %s (%% core)" % role, ("idle", "roles_pct", role)))
    for phase, key in (("idle", ("memory_idle",)), ("load peak", ("load", "memory_peak"))):
        for role in ("daemon", "worker", "keeper", "managed", "total"):
            for mem in ("Pss", "Rss", "Anonymous"):
                rows.append(("memory %s: %s %s (MB)" % (phase, role, mem), key + (role, mem + "_mb")))
    for path in API_PATHS:
        for q in ("p50_ms", "p95_ms"):
            rows.append(("API %s %s" % (path, q.split("_")[0]), ("load", "api", path, q)))
    for label in ("vpn_core.inspect", "vpn_core.health_status", "lan_core.traffic_stats", "firewall.status",
                  "vpn_core.apply", "lan_core.apply_network"):
        for q in ("p50_ms", "p95_ms"):
            rows.append(("action %s %s" % (label, q.split("_")[0]), ("load", "actions", label, q)))
    rows += [("reconcile: toggle until reconciled p50 (ms)", ("load", "reconcile", "until_reconciled", "p50_ms")),
             ("reconcile: toggle until reconciled p95 (ms)", ("load", "reconcile", "until_reconciled", "p95_ms")),
             ("reconcile: reported last_reconcile_ms p50", ("load", "reconcile", "reported_last_reconcile", "p50_ms")),
             ("WAN flap: extra CPU per flap (ms)", ("flaps", "extra_cpu_ms_per_flap"))]
    for role in ("daemon", "worker"):
        rows.append(("WAN flap: extra CPU per flap, %s (ms)" % role, ("flaps", "extra_ms_per_flap_by_role", role)))
    return rows


def verdict(go, rust):
    if not go or not rust:
        return "no data", None
    median_go, median_rust = statistics.median(go), statistics.median(rust)
    spread = max(go) - min(go)
    allowed = max(0.05 * abs(median_go), spread)
    note = "" if min(len(go), len(rust)) >= 3 else " (n<3)"
    return ("pass" if median_rust <= median_go + allowed else "FAIL") + note, round(allowed, 3)


def summary():
    runs = []
    for entry in sorted(os.listdir(RESULTS)):
        if re.match(r"round\d+-\w+\.json$", entry):
            with open(os.path.join(RESULTS, entry)) as f:
                runs.append(json.load(f))
    versions = sorted({r["version"] for r in runs}, key=lambda v: (v != "go", v))
    table = {"runs": [{"version": r["version"], "round": r["round"], "binary": r.get("binary"),
                       "errors": r.get("errors")} for r in runs], "measures": []}
    lines = ["| measure | " + " | ".join("%s median (n)" % v for v in versions) + " | Go spread | allowed | verdict |",
             "|---|" + "---|" * len(versions) + "---|---|---|"]
    for label, path in measures():
        values = {v: [x for x in (dig(r, path) for r in runs if r["version"] == v and not r.get("errors")) if x is not None]
                  for v in versions}
        if not any(values.values()):
            continue
        go = values.get("go") or []
        spread = round(max(go) - min(go), 3) if go else None
        verdict_text, allowed = verdict(go, values.get("rust") or [])
        cells = ["%s (%d)" % (round(statistics.median(values[v]), 3), len(values[v])) if values[v] else "-" for v in versions]
        lines.append("| %s | %s | %s | %s | %s |" % (label, " | ".join(cells), spread, allowed, verdict_text))
        table["measures"].append({"measure": label, "values": values, "go_spread": spread, "allowed": allowed,
                                  "verdict": verdict_text})
    failed = [r for r in runs if r.get("errors")]
    if failed:
        lines.append("")
        lines += ["failed run: %s round %s: %s" % (r["version"], r["round"], r["errors"]) for r in failed]
    text = "\n".join(lines)
    with open(RESULTS + "/summary.md", "w") as f:
        f.write(text + "\n")
    with open(RESULTS + "/summary.json", "w") as f:
        json.dump(table, f, indent=1)
    print(text)
    return 1 if failed else 0


def main(args):
    if len(args) >= 1 and args[0] == "kit":
        mode = args[1]
        if mode == "echo":
            kit_echo(*args[2:5])
        elif mode == "stream":
            kit_stream(*args[2:6])
        elif mode == "probe":
            kit_probe(*args[2:5])
        elif mode == "udp":
            kit_udp(*args[2:7])
        elif mode == "udpecho":
            kit_udpecho(*args[2:5])
        elif mode == "httpd":
            kit_httpd(*args[2:5])
        return 0
    if args and args[0] == "shim-systemctl":
        return shim_systemctl(args[1:])
    if args == ["prepare"]:
        prepare()
        return 0
    if len(args) == 3 and args[0] == "run":
        return run(args[1], args[2])
    if args == ["summary"]:
        return summary()
    if len(args) == 2 and args[0] == "probe-api":
        return probe_api(args[1])
    if len(args) == 3 and args[0] == "handover":
        return handover(args[1], args[2])
    if args == ["handover-summary"]:
        return handover_summary()
    if args == ["rehearsal"]:
        return rehearsal()
    if len(args) == 3 and args[0] == "apidump":
        return apidump(args[1], args[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
