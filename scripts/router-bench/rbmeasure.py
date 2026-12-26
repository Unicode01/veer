#!/usr/bin/env python3
"""Measurements of one router under test (rb.sh sets the topology up).

Runs in the router's network namespace; generators run in the cli and srv
namespaces and always talk to 8.8.8.8 in srv, so every byte crosses the
router. One JSON line per test goes to $RB_OUT/results.jsonl.

Tests (RB_TESTS, space separated, default all, in this order):
  idle        RB_SETTLE (10) s settle, then RB_IDLE_SECONDS (30) s with no
              traffic: CPU %, wakeups/s (context switches of every thread),
              PSS/RSS of the router's own processes (Veer and its workers,
              pppd, every OpenWrt process), host busy %
  tcp1-up / tcp1-down   iperf3, one TCP stream LAN->WAN / WAN->LAN
  tcp8-up / tcp8-down   4 iperf3 processes x 2 streams
  udp64       iperf3 UDP, 18 B payload = 64 B Ethernet frame, unlimited rate,
              one sender: forwarded packets/s at the receiver
  udp64x2     the same with two senders
  udp1400     iperf3 UDP 1400 B payload, unlimited, one sender
  udpfix      UDP 64 B frames at a fixed RB_FIXED_PPS (100000) for
              RB_SECONDS: host CPU ns per forwarded packet (everything:
              sender, router, receiver; compare against `plain`) and jitter
  rr          netperf TCP_RR (1 B request/response) RB_SECONDS: latency
              mean/p50/p90/p99/max/stddev in us and transactions/s
  rr-load     the same while two iperf3 TCP uploads fill the path
  conns       the Go perf driver's TCP echo client: RB_CONNS (40000)
              connections of 1 KiB, 16 at a time: new connections/s
  uconns      the same for UDP: RB_CONNS new UDP flows of one 64 B
              request/response each
  uconns4     uconns spread over four destination ports (four clients at
              once, the same flows and concurrency in total): a NAT port
              is unique per destination, so RB_CONNS flows to one
              address:port run a small port range dry where real clients,
              which talk to many servers, do not
Every test also records host busy cores, the router processes' CPU seconds
and the elapsed time.
"""
import json
import os
import re
import subprocess
import sys
import time

OUT = os.environ["RB_OUT"]
DUT = os.environ["RB_DUT"]
WAN = os.environ["RB_WAN"]
ROUND = int(os.environ.get("RB_ROUND", "1"))
SECONDS = int(os.environ.get("RB_SECONDS", "10"))
IDLE_SECONDS = int(os.environ.get("RB_IDLE_SECONDS", "30"))
SETTLE = int(os.environ.get("RB_SETTLE", "10"))
CONNS = int(os.environ.get("RB_CONNS", "40000"))
FIXED_PPS = int(os.environ.get("RB_FIXED_PPS", "100000"))
GODRV = os.environ.get("RB_GODRV", "/dev/shm/rb/app.test")
PIDS_SRC = os.environ.get("RB_DUT_PIDS", "true")
WORK = os.environ.get("RB_WORK", "/tmp")
TESTS = os.environ.get("RB_TESTS", "idle tcp1-up tcp1-down tcp8-up tcp8-down udp64 udp64x2 udp1400 udpfix rr rr-load conns uconns").split()
HZ = os.sysconf("SC_CLK_TCK")
NCPU = os.cpu_count()
TARGET = "8.8.8.8"
# uconns4's destinations: each run takes the next four, so two runs in a row
# both meet destinations no earlier flow holds NAT ports for
UDP_PORTS = [18082, 18083, 18084, 18085, 18086, 18087, 18088, 18089]
# iperf3 servers: port -> CPU (a client i runs on CPU i, so with four
# processes each CPU holds one sender and one receiver)
IPERF_PORTS = [(5201, 2), (5202, 3), (5203, 0), (5204, 1)]


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def ns(name, args):
    return ["ip", "netns", "exec", name] + args


def run(args, timeout, env=None, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: rc={p.returncode}\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    return p


def host_cpu():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    user, nice, system, idle, iowait, irq, softirq, steal = v[:8]
    total = sum(v[:8])
    return {"busy": total - idle - iowait, "softirq": softirq, "total": total, "t": time.monotonic()}


def tree(root):
    """root and every descendant. A child is listed under the thread that
    forked it, so read every thread's children (Veer starts its plugin
    workers from runtime threads, not the main one)."""
    pids, todo = [], [root]
    while todo:
        p = todo.pop()
        pids.append(p)
        try:
            tids = os.listdir(f"/proc/{p}/task")
        except OSError:
            continue
        for t in tids:
            try:
                with open(f"/proc/{p}/task/{t}/children") as f:
                    todo += [int(x) for x in f.read().split()]
            except OSError:
                pass
    return pids


def dut_pids():
    if PIDS_SRC.startswith("tree:"):
        return tree(int(PIDS_SRC[5:]))
    p = subprocess.run(["sh", "-c", PIDS_SRC], capture_output=True, text=True)
    return [int(x) for x in p.stdout.split() if x.isdigit()]


def proc_sample(pids):
    """{pid: (cpu jiffies, context switches, pss kB, rss kB, comm)}"""
    out = {}
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat") as f:
                st = f.read()
            comm = st[st.index("(") + 1:st.rindex(")")]
            fields = st[st.rindex(")") + 2:].split()
            cpu = int(fields[11]) + int(fields[12])
            ctx = 0
            for t in os.listdir(f"/proc/{pid}/task"):
                try:
                    with open(f"/proc/{pid}/task/{t}/status") as f:
                        for line in f:
                            if line.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")):
                                ctx += int(line.split()[1])
                except OSError:
                    pass
            pss = rss = 0
            try:
                with open(f"/proc/{pid}/smaps_rollup") as f:
                    for line in f:
                        if line.startswith("Pss:"):
                            pss = int(line.split()[1])
                        elif line.startswith("Rss:"):
                            rss = int(line.split()[1])
            except OSError:
                pass
            out[pid] = (cpu, ctx, pss, rss, comm)
        except (OSError, ValueError, IndexError):
            pass
    return out


def proc_delta(a, b):
    cpu = ctx = 0
    for pid, v in b.items():
        base = a.get(pid, (0, 0, 0, 0, ""))
        # a thread that exited takes its counts along: never below zero
        cpu += max(0, v[0] - base[0])
        ctx += max(0, v[1] - base[1])
    pss = sum(v[2] for v in b.values())
    rss = sum(v[3] for v in b.values())
    return cpu / HZ, ctx, pss / 1024.0, rss / 1024.0


class Window:
    """Host CPU and router-process counters around a test."""

    def __enter__(self):
        self.pids = dut_pids()
        self.p0 = proc_sample(self.pids)
        self.h0 = host_cpu()
        return self

    def __exit__(self, *exc):
        self.h1 = host_cpu()
        self.p1 = proc_sample(sorted(set(self.pids) | set(dut_pids())))
        return False

    def stats(self):
        el = self.h1["t"] - self.h0["t"]
        busy = (self.h1["busy"] - self.h0["busy"]) / HZ
        sirq = (self.h1["softirq"] - self.h0["softirq"]) / HZ
        cpu, ctx, pss, rss = proc_delta(self.p0, self.p1)
        return {
            "elapsed": round(el, 3),
            "host_busy_cores": round(busy / el, 3),
            "host_softirq_cores": round(sirq / el, 3),
            "dut_cpu_s": round(cpu, 3),
            "dut_wakeups": ctx,
            "dut_pss_mb": round(pss, 2),
            "dut_rss_mb": round(rss, 2),
            "dut_procs": len(self.p1),
        }


def emit(test, **kw):
    rec = {"dut": DUT, "wan": WAN, "round": ROUND, "test": test, "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    rec.update(kw)
    with open(os.path.join(OUT, "results.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
    log(f"{test}: " + ", ".join(f"{k}={v}" for k, v in kw.items() if k not in ("procs",)))


def iperf_servers():
    for port, cpu in IPERF_PORTS:
        run(ns("srv", ["taskset", "-c", str(cpu), "iperf3", "-s", "-B", TARGET, "-p", str(port), "-D",
                       "--logfile", f"{WORK}/iperf3-{port}.log"]), 10)
    run(ns("srv", ["netserver", "-L", TARGET, "-p", "12865"]), 10)
    env = dict(os.environ, FORWARD_PERF_HELPER="1", FORWARD_PERF_HELPER_ROLE="backend",
               FORWARD_PERF_PROTOCOL="tcp", FORWARD_PERF_TCP_MODE="echo", FORWARD_PERF_BACKEND_ADDR=f"{TARGET}:18081")
    subprocess.Popen(ns("srv", [GODRV, "-test.run", "^TestDataplanePerfHelperProcess$", "-test.v=false"]), env=env,
                     stdout=open(f"{WORK}/go-backend-tcp.log", "w"), stderr=subprocess.STDOUT)
    env = dict(env, FORWARD_PERF_PROTOCOL="udp", FORWARD_PERF_BACKEND_ADDR=f"{TARGET}:18082", FORWARD_PERF_BACKEND_WORKERS="2")
    subprocess.Popen(ns("srv", [GODRV, "-test.run", "^TestDataplanePerfHelperProcess$", "-test.v=false"]), env=env,
                     stdout=open(f"{WORK}/go-backend-udp.log", "w"), stderr=subprocess.STDOUT)
    # uconns4's other destinations
    for port in UDP_PORTS[1:]:
        env = dict(env, FORWARD_PERF_BACKEND_ADDR=f"{TARGET}:{port}", FORWARD_PERF_BACKEND_WORKERS="1")
        subprocess.Popen(ns("srv", [GODRV, "-test.run", "^TestDataplanePerfHelperProcess$", "-test.v=false"]), env=env,
                         stdout=open(f"{WORK}/go-backend-udp-{port}.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(1)


def iperf_clients(nproc, extra, seconds=None, pin=True):
    seconds = seconds or SECONDS
    procs = []
    for i in range(nproc):
        port = IPERF_PORTS[i][0]
        args = ["iperf3", "-c", TARGET, "-p", str(port), "-t", str(seconds), "-J", "--connect-timeout", "3000"] + extra
        if pin:
            args = ["taskset", "-c", str(i % NCPU)] + args
        procs.append(subprocess.Popen(ns("cli", args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    outs = []
    for p in procs:
        try:
            o, e = p.communicate(timeout=seconds + 40)
        except subprocess.TimeoutExpired:
            p.kill()
            o, e = p.communicate()
        try:
            outs.append(json.loads(o))
        except ValueError:
            outs.append({"error": f"rc={p.returncode} {e[-500:]} {o[-500:]}"})
    return outs


def tcp_test(name, nproc, streams, reverse):
    extra = ["-P", str(streams)] + (["-R"] if reverse else [])
    with Window() as w:
        outs = iperf_clients(nproc, extra)
    errs = [o.get("error") for o in outs if o.get("error")]
    if errs:
        emit(name, error="; ".join(errs)[:500], **w.stats())
        return
    bps = sum(o["end"]["sum_received"]["bits_per_second"] for o in outs)
    retr = sum(o["end"].get("sum_sent", {}).get("retransmits", 0) or 0 for o in outs)
    emit(name, gbps=round(bps / 1e9, 3), retransmits=retr, **w.stats())


def udp_test(name, nproc, length, rate):
    extra = ["-u", "-l", str(length), "-b", str(rate)]
    with Window() as w:
        outs = iperf_clients(nproc, extra)
    errs = [o.get("error") for o in outs if o.get("error")]
    if errs:
        emit(name, error="; ".join(errs)[:500], **w.stats())
        return
    sent = recv = 0
    secs = 0.0
    jit = []
    for o in outs:
        s = o["end"]["sum"]
        sent += s["packets"]
        recv += s["packets"] - s["lost_packets"]
        secs = max(secs, s["seconds"])
        jit.append(s.get("jitter_ms", 0.0))
    st = w.stats()
    rec = {"rx_pps": round(recv / secs), "tx_pps": round(sent / secs), "loss_pct": round(100.0 * (sent - recv) / max(sent, 1), 2),
           "rx_gbps": round(recv * length * 8 / secs / 1e9, 3), "jitter_ms": round(max(jit), 4)}
    if recv:
        # all CPU of the box per forwarded packet, and the softirq part of it:
        # with veth every hop (the router's TC/bridge/netfilter/routing and the
        # receiver's delivery) runs in NET_RX softirq; the senders' syscalls and
        # iperf3's own loops do not
        rec["host_ns_per_pkt"] = round(st["host_busy_cores"] * st["elapsed"] * 1e9 / recv)
        rec["softirq_ns_per_pkt"] = round(st["host_softirq_cores"] * st["elapsed"] * 1e9 / recv)
    emit(name, **rec, **st)


NETPERF_FIELDS = ["MIN_LATENCY", "P50_LATENCY", "P90_LATENCY", "P99_LATENCY", "MAX_LATENCY", "MEAN_LATENCY", "STDDEV_LATENCY", "THROUGHPUT"]


def netperf_rr():
    p = run(ns("cli", ["taskset", "-c", "1", "netperf", "-H", TARGET, "-t", "TCP_RR", "-l", str(SECONDS), "-P", "0", "--",
                       "-o", ",".join(NETPERF_FIELDS)]), SECONDS + 30, check=False)
    vals = p.stdout.strip().splitlines()[-1].split(",") if p.stdout.strip() else []
    if len(vals) != len(NETPERF_FIELDS):
        return {"error": (p.stdout + p.stderr)[-500:]}
    v = dict(zip(NETPERF_FIELDS, (float(x) for x in vals)))
    return {"lat_min_us": v["MIN_LATENCY"], "lat_p50_us": v["P50_LATENCY"], "lat_p90_us": v["P90_LATENCY"],
            "lat_p99_us": v["P99_LATENCY"], "lat_max_us": v["MAX_LATENCY"], "lat_mean_us": round(v["MEAN_LATENCY"], 2),
            "lat_stddev_us": round(v["STDDEV_LATENCY"], 2), "trans_per_s": round(v["THROUGHPUT"])}


def rr_test(name, load):
    bg = []
    if load:
        for port in (5203, 5204):
            bg.append(subprocess.Popen(ns("cli", ["iperf3", "-c", TARGET, "-p", str(port), "-t", str(SECONDS + 4), "-J"]),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        time.sleep(2)
    with Window() as w:
        r = netperf_rr()
    load_gbps = None
    for p in bg:
        o, _ = p.communicate(timeout=SECONDS + 40)
        try:
            load_gbps = (load_gbps or 0) + json.loads(o)["end"]["sum_received"]["bits_per_second"] / 1e9
        except (ValueError, KeyError):
            pass
    if load_gbps is not None:
        r["load_gbps"] = round(load_gbps, 3)
    emit(name, **r, **w.stats())


def conn_test(name, proto):
    port = 18081 if proto == "tcp" else 18082
    env = dict(os.environ, FORWARD_PERF_HELPER="1", FORWARD_PERF_HELPER_ROLE="client", FORWARD_PERF_PROTOCOL=proto,
               FORWARD_PERF_TCP_MODE="echo", FORWARD_PERF_TARGET_ADDR=f"{TARGET}:{port}",
               FORWARD_PERF_CONNECTIONS=str(CONNS), FORWARD_PERF_CONCURRENCY=os.environ.get("RB_CONC", "16"),
               FORWARD_PERF_BYTES_PER_CONN="1024" if proto == "tcp" else "64",
               FORWARD_PERF_IO_CHUNK_BYTES="1024" if proto == "tcp" else "64",
               FORWARD_PERF_STEADY_SECONDS="0", FORWARD_PERF_CONN_DEADLINE_MS="20000", FORWARD_PERF_CONN_IDLE_MS="5000")
    ct0 = read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    with Window() as w:
        p = run(ns("cli", [GODRV, "-test.run", "^TestDataplanePerfHelperProcess$", "-test.v=false"]), 600, env=env, check=False)
    st = w.stats()
    try:
        res = json.loads(p.stdout.strip().splitlines()[-1])
        el = res["elapsed_seconds"]
        emit(name, conns_per_s=round(CONNS / el), conns=CONNS, client_elapsed=round(el, 3),
             conntrack_after=read_int("/proc/sys/net/netfilter/nf_conntrack_count"), conntrack_before=ct0, **st)
    except (ValueError, KeyError, IndexError):
        emit(name, error=(p.stdout + p.stderr)[-500:], **st)


def next_udp_ports(n):
    """The next n of UDP_PORTS, counted per router in WORK."""
    path = os.path.join(WORK, "uconns4.next")
    start = read_int(path) or 0
    with open(path, "w") as f:
        f.write(str((start + n) % len(UDP_PORTS)))
    return [UDP_PORTS[(start + i) % len(UDP_PORTS)] for i in range(n)]


def conn_multi_test(name, proto, ports):
    """conn_test's flows over len(ports) destinations: one client per port, all at once."""
    per = CONNS // len(ports)
    conc = max(1, int(os.environ.get("RB_CONC", "16")) // len(ports))
    env = dict(os.environ, FORWARD_PERF_HELPER="1", FORWARD_PERF_HELPER_ROLE="client", FORWARD_PERF_PROTOCOL=proto,
               FORWARD_PERF_TCP_MODE="echo", FORWARD_PERF_CONNECTIONS=str(per), FORWARD_PERF_CONCURRENCY=str(conc),
               FORWARD_PERF_BYTES_PER_CONN="64", FORWARD_PERF_IO_CHUNK_BYTES="64",
               FORWARD_PERF_STEADY_SECONDS="0", FORWARD_PERF_CONN_DEADLINE_MS="20000", FORWARD_PERF_CONN_IDLE_MS="5000")
    ct0 = read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    with Window() as w:
        t0 = time.monotonic()
        procs = [subprocess.Popen(ns("cli", [GODRV, "-test.run", "^TestDataplanePerfHelperProcess$", "-test.v=false"]),
                                  env=dict(env, FORWARD_PERF_TARGET_ADDR=f"{TARGET}:{port}"),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for port in ports]
        outs = [p.communicate(timeout=600) for p in procs]
        wall = time.monotonic() - t0
    st = w.stats()
    try:
        els = [json.loads(o.strip().splitlines()[-1])["elapsed_seconds"] for o, _ in outs]
        # the clients run side by side for about the same time: their rates add up
        emit(name, conns_per_s=round(sum(per / el for el in els)), conns=per * len(ports), destinations=len(ports), first_port=ports[0],
             client_elapsed=round(max(els), 3), wall_elapsed=round(wall, 3),
             conntrack_after=read_int("/proc/sys/net/netfilter/nf_conntrack_count"), conntrack_before=ct0, **st)
    except (ValueError, KeyError, IndexError):
        emit(name, error="".join(o + e for o, e in outs)[-500:], **st)


def read_int(path):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def idle_test():
    time.sleep(SETTLE)
    w = Window()
    with w:
        time.sleep(IDLE_SECONDS)
    st = w.stats()
    el = st["elapsed"]
    procs = {}
    for pid, v in w.p1.items():
        procs.setdefault(v[4], 0)
        procs[v[4]] += 1
    emit("idle", dut_cpu_pct=round(100.0 * st["dut_cpu_s"] / el, 3), dut_wakeups_per_s=round(st["dut_wakeups"] / el, 2),
         host_busy_pct=round(100.0 * st["host_busy_cores"], 3), procs=procs, **st)


def main():
    # RB_SERVERS=0: an earlier run in this router left the servers up
    if os.environ.get("RB_SERVERS", "1") != "0":
        iperf_servers()
        emit("setup", setup_seconds=float(os.environ.get("RB_SETUP_SECONDS", "0")))
    for t in TESTS:
        log(f"test {t}")
        try:
            if t == "idle":
                idle_test()
            elif t == "tcp1-up":
                tcp_test(t, 1, 1, False)
            elif t == "tcp1-down":
                tcp_test(t, 1, 1, True)
            elif t == "tcp8-up":
                tcp_test(t, 4, 2, False)
            elif t == "tcp8-down":
                tcp_test(t, 4, 2, True)
            elif t == "udp64":
                udp_test(t, 1, 18, 0)
            elif t == "udp64x2":
                udp_test(t, 2, 18, 0)
            elif t == "udp1400":
                udp_test(t, 1, 1400, 0)
            elif t == "udpfix":
                udp_test(t, 1, 18, FIXED_PPS * 18 * 8)
            elif t == "rr":
                rr_test(t, False)
            elif t == "rr-load":
                rr_test(t, True)
            elif t == "conns":
                conn_test(t, "tcp")
            elif t == "uconns":
                conn_test(t, "udp")
            elif t == "uconns4":
                conn_multi_test(t, "udp", next_udp_ports(4))
            else:
                log(f"unknown test {t}")
        except Exception as e:  # keep going: one failed test must not lose the others
            emit(t, error=str(e)[:500])
        time.sleep(2)


if __name__ == "__main__":
    main()
