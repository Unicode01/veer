#!/usr/bin/env python3
"""State snapshot of a running Veer daemon and its network namespace, and a
diff of two snapshots (phase 5: docs/riir/phase5.md, groups 5a and 5b).
Go/Rust-neutral: it reads the kernel through iproute2, bpftool and wg, the
daemon only through its HTTP API, and the processes through /proc and the
service cgroup.

  ab_state.py snap [options] OUT.json
      --url URL          API base (default http://127.0.0.1:18080)
      --token T          web token (Bearer); --admin A  plugin admin token
      --netns PATH       enter this network namespace first (default: the
                         caller's, which must be the daemon's)
      --unit UNIT        the daemon's systemd unit (its cgroup lists the
                         processes); else --pid PID (the daemon and its
                         descendants)
      --pins DIR         the daemon's bpffs state directory (listed)
      --resources LIST   plugin resource records to record, comma separated
                         PLUGIN/KIND (key, enabled and data of each record)
  ab_state.py diff A.json B.json
      prints what differs, exit 1 if anything does

What a snapshot holds: links (name, ifindex, kind, master, MTU, MAC, alias,
state) and their addresses; IPv4 and IPv6 routes of every table; policy
rules; permanent neighbours; the XDP, tc and tcx attachments (bpftool net);
WireGuard interfaces and peers; the kernel runtime's map entry counts per
engine (rules, flows, NAT); the rules, egress NATs and their counters; the
plugins (version, status, enabled, error) and the firewall's status; the
processes of the daemon's service by role (daemon, plugin workers, process
keepers, managed processes, others) with PID and start time; the bpffs pins;
optionally plugin resource records (configuration a hot restart or an
upgrade must not lose).

The diff ignores timestamps and program IDs (TIMESTAMP_KEYS, VOLATILE_KEYS),
lets counters grow but reports a counter that went down (a reset), reports
a gauge (map entries, active connections) only when it falls to zero from
a positive value, and compares everything else for equality. The daemon's
own PID is volatile (a hot restart replaces it); worker, keeper and
managed-process PIDs and start times are compared (they must survive one).
"""
import ctypes
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

CLONE_NEWNET = 0x40000000

# Keys whose values change with time alone.
TIMESTAMP_KEYS = re.compile(
    r"(^|_)(at|time|timestamp|since|uptime|uptime_seconds|latest_handshake|expires|age|last_seen|"
    r"last_[a-z_]*_ms|[a-z_]*_ms|duration[a-z_]*|taken|elapsed)$")
# Keys that name an object instance rather than its configuration.
VOLATILE_KEYS = {"taken_at", "prog_id", "prog_ids", "daemon_pid", "binary_hash", "generation",
                 "applied_generation", "requested_generation", "prepared_generation", "speed_in", "speed_out",
                 "id_xdp", "map_ids", "btf_id"}
# Counters: may only grow.
COUNTER_KEYS = re.compile(r"(^|_)(bytes|packets|pkts|hits|drops|dropped|conns|matched|total|transfer)(_in|_out|_rx|_tx)?$")
# Counters by place: the firewall's hit counters (policies[].counters, the
# global drop reasons, the drop log) and evasive_drops.
COUNTER_PATHS = re.compile(r"/counters/[^/]+$|/firewall_status/(global|drop_log)/[^/]+$|/evasive_drops$")
# Gauges: reported only when they fall to zero from a positive value.
GAUGE_KEYS = re.compile(r"(^|_)(entries|active_conns|nat_table_size|active_entries|current_conns|size)$")


# --- collection -------------------------------------------------------------

def setns(path):
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = os.open(path, os.O_RDONLY)
    try:
        if libc.setns(fd, CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), "setns " + path)
    finally:
        os.close(fd)


def run(*args):
    result = subprocess.run(list(args), capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else ""


def run_json(*args):
    text = run(*args)
    try:
        return json.loads(text) if text.strip() else []
    except ValueError:
        return []


class Api:
    def __init__(self, url, token, admin=""):
        parsed = urllib.parse.urlsplit(url)
        self.host, self.port = parsed.hostname, parsed.port or 80
        self.token, self.admin = token, admin

    def call(self, method, path, payload=None, timeout=30):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
        if self.admin:
            headers["X-Veer-Plugin-Admin"] = self.admin
        try:
            conn.request(method, path, None if payload is None else json.dumps(payload), headers)
            response = conn.getresponse()
            body = response.read()
            try:
                return response.status, json.loads(body) if body else None
            except ValueError:
                return response.status, body.decode(errors="replace")[:400]
        except OSError as err:
            return 0, str(err)
        finally:
            conn.close()

    def get(self, path):
        code, body = self.call("GET", path)
        return body if code == 200 else {"_http": code, "_body": str(body)[:200]}

    def action(self, plugin, name, payload=None):
        code, body = self.call("POST", "/api/plugins/%s/actions/%s" % (plugin, name), {"payload": payload or {}})
        if code != 200 or not isinstance(body, dict):
            return {"_http": code, "_body": str(body)[:200]}
        return body.get("result", body)


def links():
    out, addrs = {}, {}
    for link in run_json("ip", "-j", "-d", "link", "show"):
        name = link.get("ifname")
        info = link.get("linkinfo") or {}
        out[name] = {
            "ifindex": link.get("ifindex"), "kind": info.get("info_kind", ""), "master": link.get("master", ""),
            "mtu": link.get("mtu"), "mac": link.get("address", ""), "alias": link.get("ifalias", ""),
            "up": "UP" in (link.get("flags") or []), "operstate": link.get("operstate", ""),
            "slave_kind": info.get("info_slave_kind", ""), "xdp": bool(link.get("xdp")),
        }
    for link in run_json("ip", "-j", "addr", "show"):
        addrs[link.get("ifname")] = sorted("%s/%s" % (a.get("local"), a.get("prefixlen"))
                                           for a in link.get("addr_info") or [] if a.get("scope") != "link"
                                           or a.get("family") == "inet")
    return out, addrs


def route_text(route, family):
    keys = ("type", "dst", "gateway", "dev", "table", "protocol", "scope", "metric", "prefsrc", "via")
    parts = [family]
    for key in keys:
        value = route.get(key)
        if value not in (None, "", []):
            parts.append("%s=%s" % (key, json.dumps(value, sort_keys=True) if isinstance(value, dict) else value))
    for hop in route.get("nexthops") or []:
        parts.append("nexthop=%s@%s" % (hop.get("gateway", ""), hop.get("dev", "")))
    return " ".join(parts)


def routes():
    out = []
    for family, flag in (("inet", "-4"), ("inet6", "-6")):
        for route in run_json("ip", "-j", flag, "route", "show", "table", "all"):
            if family == "inet6" and str(route.get("dst", "")).startswith("ff00::"):
                continue
            out.append(route_text(route, family))
    return sorted(out)


def policy_rules():
    out = []
    for family, flag in (("inet", "-4"), ("inet6", "-6")):
        for rule in run_json("ip", "-j", flag, "rule", "show"):
            out.append(family + " " + json.dumps(rule, sort_keys=True))
    return sorted(out)


def permanent_neighbours():
    return sorted("%s %s %s" % (n.get("dev"), n.get("dst"), n.get("lladdr", ""))
                  for n in run_json("ip", "-j", "neigh", "show", "nud", "permanent"))


def attachments():
    out = {}
    for entry in run_json("bpftool", "-j", "net", "show"):
        for kind in ("xdp", "tc", "tcx", "flow_dissector", "netfilter", "netkit"):
            for item in entry.get(kind) or []:
                dev = item.get("devname", str(item.get("ifindex", "?")))
                label = "%s:%s:%s" % (kind, item.get("kind", item.get("mode", "")), item.get("name", ""))
                out.setdefault(dev, []).append(label)
    return {dev: sorted(items) for dev, items in out.items()}


def wireguard():
    out = {}
    for line in run("wg", "show", "all", "dump").splitlines():
        fields = line.split("\t")
        if len(fields) == 5:
            out[fields[0]] = {"public_key": fields[2], "listen_port": fields[3], "fwmark": fields[4], "peers": {}}
        elif len(fields) == 9 and fields[0] in out:
            out[fields[0]]["peers"][fields[1]] = {"endpoint": fields[3], "allowed_ips": fields[4],
                                                 "latest_handshake": int(fields[5] or 0),
                                                 "transfer_rx": int(fields[6] or 0), "transfer_tx": int(fields[7] or 0)}
    return out


def start_ticks(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            stat = f.read()
        return int(stat[stat.rindex(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return 0


def argv(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return []


def role(pid, main_pid, args):
    first = os.path.basename(args[0]) if args else ""
    if pid == main_pid:
        return "daemon"
    if first == "veer-plugin-worker" or "veer-plugin-worker" in first:
        return "worker"
    if first == "veer-process-keeper":
        return "keeper"
    if first in ("sing-box", "mihomo"):
        return "managed"
    return "other"


def unit_pids(unit):
    group = run("systemctl", "show", "-p", "ControlGroup", "--value", unit).strip()
    main = int(run("systemctl", "show", "-p", "MainPID", "--value", unit).strip() or 0)
    found = []
    if group:
        for root, _dirs, files in os.walk("/sys/fs/cgroup" + group):
            if "cgroup.procs" in files:
                try:
                    with open(os.path.join(root, "cgroup.procs")) as f:
                        found += [int(p) for p in f.read().split()]
                except OSError:
                    pass
    return main, sorted(set(found))


def descendants(pid):
    children = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open("/proc/%s/stat" % entry) as f:
                    stat = f.read()
                children.setdefault(int(stat[stat.rindex(")") + 2:].split()[1]), []).append(int(entry))
            except (OSError, ValueError):
                pass
    out, todo = [], [pid]
    while todo:
        current = todo.pop()
        out.append(current)
        todo += children.get(current, [])
    return sorted(out)


def processes(unit=None, pid=None):
    if unit:
        main, pids = unit_pids(unit)
    else:
        main, pids = pid or 0, descendants(pid) if pid else []
    out = {"daemon_pid": main, "daemon_start": 0, "roles": {}}
    for p in pids:
        args = argv(p)
        kind = role(p, main, args)
        if kind == "daemon":
            out["daemon_start"] = start_ticks(p)
            continue
        name = os.path.basename(args[0]) if args else "?"
        detail = " ".join(a for a in args[1:] if not a.startswith("/proc/self/fd"))[:120]
        out["roles"].setdefault(kind, []).append({"pid": p, "start": start_ticks(p), "name": name, "args": detail})
    for items in out["roles"].values():
        items.sort(key=lambda item: (item["name"], item["args"], item["pid"]))
    out["daemon_start_volatile"] = out.pop("daemon_start")
    return out


def kernel_view(api):
    body = api.get("/api/kernel/runtime")
    if not isinstance(body, dict) or "engines" not in body:
        return body
    keep = ("loaded", "available", "active_entries", "attachments", "attachments_healthy", "attachment_mode",
            "rules_map_entries", "flows_map_entries", "nat_map_entries", "nat_map_peer_entries", "degraded",
            "pressure_active", "last_reconcile_error")
    return {e.get("name"): {k: e.get(k) for k in keep if k in e} for e in body.get("engines") or []}


def items(body, key):
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        return body.get(key) or body.get("items") or []
    return []


def plugin_resources(api, kinds):
    """{"plugin/kind": {key: {"enabled", "data"}}} of the given resource kinds
    ({plugin: [kind, ...]}); revisions and timestamps of the records are left
    out (a plugin may rewrite a record with the same content)."""
    out = {}
    for plugin in sorted(kinds):
        for kind in kinds[plugin]:
            body = api.get("/api/plugins/%s/resources/%s?limit=256" % (plugin, kind))
            if isinstance(body, dict) and "_http" not in body:
                out["%s/%s" % (plugin, kind)] = {str(r.get("key")): {"enabled": r.get("enabled"), "data": r.get("data")}
                                                 for r in body.get("records") or [] if isinstance(r, dict)}
            else:
                out["%s/%s" % (plugin, kind)] = body
    return out


def snap(api, unit=None, pid=None, pins=None, resources=None):
    link_view, addr_view = links()
    out = {
        "taken_at": time.time(),
        "links": link_view,
        "addresses": addr_view,
        "routes": routes(),
        "policy_rules": policy_rules(),
        "neighbours_permanent": permanent_neighbours(),
        "attachments": attachments(),
        "wireguard": wireguard(),
        "kernel": kernel_view(api),
    }
    rules = items(api.get("/api/rules"), "rules")
    out["rules"] = {str(r.get("id")): {k: v for k, v in r.items() if k != "id"} for r in rules if isinstance(r, dict)}
    stats = items(api.get("/api/rules/stats?page_size=500"), "items")
    out["rule_counters"] = {str(s.get("rule_id")): {k: s.get(k) for k in ("total_conns", "rejected_conns", "bytes_in",
                                                                         "bytes_out", "active_conns", "nat_table_size")}
                            for s in stats if isinstance(s, dict)}
    nats = items(api.get("/api/egress-nats"), "egress_nats")
    out["egress_nats"] = {str(n.get("id")): {k: v for k, v in n.items() if k != "id"} for n in nats if isinstance(n, dict)}
    stats = items(api.get("/api/egress-nats/stats?page_size=500"), "items")
    out["egress_nat_counters"] = {str(s.get("egress_nat_id")): {k: s.get(k) for k in ("total_conns", "bytes_in", "bytes_out",
                                                                                     "active_conns", "nat_table_size")}
                                  for s in stats if isinstance(s, dict)}
    plugins = api.get("/api/plugins")
    out["plugins"] = {p.get("id"): {k: p.get(k) for k in ("version", "status", "enabled", "error", "runtime_error")
                                    if p.get(k) not in (None, "")}
                      for p in (plugins.get("plugins") or [] if isinstance(plugins, dict) else [])}
    if "firewall" in out["plugins"]:
        out["firewall_status"] = api.action("firewall", "status")
    if resources:
        out["resources"] = plugin_resources(api, resources)
    out["processes"] = processes(unit, pid)
    if pins:
        listing = []
        for root, dirs, files in os.walk(pins):
            rel = os.path.relpath(root, pins)
            listing += [os.path.normpath(os.path.join(rel, name)) for name in dirs + files]
        out["pins"] = sorted(listing)
    return out


# --- diff -------------------------------------------------------------------

def leaf_kind(key):
    if key in VOLATILE_KEYS or key.endswith("_volatile") or TIMESTAMP_KEYS.search(key):
        return "ignore"
    if GAUGE_KEYS.search(key):
        return "gauge"
    if COUNTER_KEYS.search(key):
        return "counter"
    return "value"


def path_kind(path, key):
    kind = leaf_kind(key) if key else "value"
    if kind == "value" and COUNTER_PATHS.search(path):
        return "counter"
    return kind


def is_number(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def compare(a, b, path, out, key=""):
    kind = path_kind(path, key)
    if kind == "ignore":
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            sub = "%s/%s" % (path, k)
            if k not in a:
                # A counter or gauge that appears grew from an omitted zero.
                if path_kind(sub, str(k)) == "value" or not is_number(b[k]):
                    if path_kind(sub, str(k)) != "ignore":
                        out.append("%s: added %s" % (sub, json.dumps(b[k], sort_keys=True)[:300]))
            elif k not in b:
                kind_k = path_kind(sub, str(k))
                if kind_k == "value" or not is_number(a[k]) or a[k] > 0:
                    if kind_k != "ignore":
                        out.append("%s: removed (was %s)" % (sub, json.dumps(a[k], sort_keys=True)[:300]))
            else:
                compare(a[k], b[k], sub, out, str(k))
        return
    if isinstance(a, list) and isinstance(b, list):
        if all(not isinstance(x, (dict, list)) for x in a + b):
            if sorted(map(str, a)) != sorted(map(str, b)):
                gone = sorted(set(map(str, a)) - set(map(str, b)))
                new = sorted(set(map(str, b)) - set(map(str, a)))
                out.append("%s: -%s +%s" % (path, gone[:20], new[:20]))
            return
        if len(a) != len(b):
            out.append("%s: %d items -> %d" % (path, len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            compare(x, y, "%s[%d]" % (path, i), out)
        return
    numbers = is_number(a) and is_number(b)
    if kind == "counter" and numbers:
        if b < a:
            out.append("%s: counter went down %s -> %s" % (path, a, b))
        return
    if kind == "gauge" and numbers:
        if a > 0 and b == 0:
            out.append("%s: fell to zero (was %s)" % (path, a))
        return
    if a != b:
        out.append("%s: %s -> %s" % (path, json.dumps(a)[:200], json.dumps(b)[:200]))


def diff(a, b):
    out = []
    compare(a, b, "", out)
    return out


# --- command line -----------------------------------------------------------

def main(argv_list):
    if len(argv_list) >= 3 and argv_list[0] == "diff":
        with open(argv_list[1]) as f:
            a = json.load(f)
        with open(argv_list[2]) as f:
            b = json.load(f)
        lines = diff(a, b)
        for line in lines:
            print(line)
        print("%d difference(s)" % len(lines))
        return 1 if lines else 0
    if len(argv_list) >= 2 and argv_list[0] == "snap":
        opts = {"--url": "http://127.0.0.1:18080", "--token": "", "--admin": "", "--netns": "", "--unit": "",
                "--pid": "", "--pins": "", "--resources": ""}
        args = argv_list[1:]
        while len(args) > 1 and args[0] in opts:
            opts[args[0]] = args[1]
            args = args[2:]
        if len(args) != 1:
            print(__doc__, file=sys.stderr)
            return 2
        if opts["--netns"]:
            setns(opts["--netns"])
        api = Api(opts["--url"], opts["--token"], opts["--admin"])
        kinds = {}
        for item in filter(None, opts["--resources"].split(",")):
            plugin, _, kind = item.partition("/")
            kinds.setdefault(plugin, []).append(kind)
        state = snap(api, unit=opts["--unit"] or None, pid=int(opts["--pid"]) if opts["--pid"] else None,
                     pins=opts["--pins"] or None, resources=kinds or None)
        with open(args[0], "w") as f:
            json.dump(state, f, indent=1, sort_keys=True)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
