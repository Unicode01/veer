#!/usr/bin/env python3
"""Go baseline vs Rust release on one workload (phase 5, docs/riir/phase5.md
§5a). Box side, root, inside the root test wrapper (netns_wrap.sh): each
`prepare` and `run` gets a private network and mount namespace, and refuses
to start in the host's. ab_riir_box.sh drives it; it grew out of
.tmp/native/ab_plugins.py (the goja vs native plugin A/B).

  ab_riir.py prepare            build the install every run starts from
  ab_riir.py run VERSION ROUND  one measured run of $AB_DIR/bin/VERSION/veer
  ab_riir.py summary            medians, Go's spread and the §3 verdicts
  ab_riir.py kit ...            traffic helpers (echo, stream, probe), run
                                in the peer namespaces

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
"""
import ctypes
import gzip
import http.client
import json
import math
import os
import re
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
PORT = 18080
TOKEN = "ab-riir-web-token-0123456789abcdef0123"
ADMIN = "ab-riir-plugin-admin-0123456789abcdef"
PLUGINS = ("firewall", "wan_core", "lan_core", "vpn_core")
BPF_STATE = "/sys/fs/bpf/veer-ab"
CLK = os.sysconf("SC_CLK_TCK")
SELF = os.path.abspath(__file__)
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


def kit_stream(host, port, out, stop):
    """One connection, an 8-byte sequence number every 20 ms, echoed back."""
    status = {"seq": 0, "max_gap_ms": 0, "ok": True, "started": round(time.time(), 3)}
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
            status["max_gap_ms"] = max(status["max_gap_ms"], round((now - last) * 1000, 1))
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
    def __init__(self, keys):
        self.keys = keys
        self.procs = []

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
        self.spawn("abx", ["python3", "-I", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", RUN + "/www"])
        self.spawn("abx", ["python3", "-I", SELF, "kit", "echo", "0.0.0.0", "9001", RUN + "/peers-9001"])
        for port in (7080, 7081, 7090):
            self.spawn("abl", ["python3", "-I", SELF, "kit", "echo", "0.0.0.0", str(port), RUN + "/peers-%d" % port])
        self.spawn("abl", ["iperf3", "-s", "-p", "5201"])
        self.spawn("abx", ["iperf3", "-s", "-p", "5202"])
        time.sleep(1)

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
           "nsenter", "--target=%d" % os.getpid(), "--net", "--mount", "--wdns=" + INSTALL, "--",
           INSTALL + "/veer", "--config", INSTALL + "/config.json")
        group = sh("systemctl", "show", "-p", "ControlGroup", "--value", self.unit)
        self.cgroup = "/sys/fs/cgroup" + group if group else None

    def main_pid(self):
        self.main = int(sh("systemctl", "show", "-p", "MainPID", "--value", self.unit, check=False) or 0)
        return self.main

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


def wait_plugins(t0, timeout=180, enable=False):
    deadline = t0 + timeout
    view = {}
    enabled = set()
    while time.time() < deadline:
        view = plugin_view()
        if enable:
            for pid in PLUGINS:
                if pid in view and not view[pid].get("enabled") and pid not in enabled:
                    code, body = quick("POST", "/api/plugins/%s/state" % pid, {"enabled": True}, timeout=30)
                    log("enable", pid, code, "" if code == 200 else str(body)[:200])
                    enabled.add(pid)
        if all(view.get(pid, {}).get("status") == "active" for pid in PLUGINS):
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


def snapshot(service, path):
    import ab_state  # noqa: E402 - next to this file
    try:
        state = ab_state.snap(ab_state.Api("http://127.0.0.1:%d" % PORT, TOKEN, ADMIN), unit=service.unit, pins=BPF_STATE)
        with open(path, "w") as f:
            json.dump(state, f, indent=1, sort_keys=True)
    except Exception as err:  # noqa: BLE001 - a snapshot never fails a run
        log("snapshot failed:", err)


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
        return 0
    if args == ["prepare"]:
        prepare()
        return 0
    if len(args) == 3 and args[0] == "run":
        return run(args[1], args[2])
    if args == ["summary"]:
        return summary()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
