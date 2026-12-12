"""CPU and context switches of Veer's processes over a window.
usage: python3 wakeups_tree.py SECONDS LABEL
Watches every process in this network namespace whose name starts with
"veer" (the daemon, plugin workers, the process keeper) and their children.
CPU is per process from /proc/PID/stat (threads that exit in the window
included); voluntary + nonvoluntary switches of the threads alive at both
ends approximate wakeups. Prints one RESULT line for collection."""
import os, sys, time

HZ = os.sysconf("SC_CLK_TCK")
MYNS = os.readlink("/proc/self/ns/net")


def procs():
    kids, comm = {}, {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            st = open(f"/proc/{pid}/stat").read()
            ns = os.readlink(f"/proc/{pid}/ns/net")
        except OSError:
            continue
        if ns != MYNS:
            continue
        p = int(pid)
        comm[p] = st[st.index("(") + 1:st.rindex(")")]
        ppid = int(st[st.rindex(")") + 2:].split()[1])
        kids.setdefault(ppid, []).append(p)
    todo = [p for p, c in comm.items() if c.startswith("veer")]
    seen = set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        todo.extend(kids.get(p, []))
    return sorted((p, comm[p]) for p in seen)


def ticks(path):
    st = open(path).read()
    f = st[st.rindex(")") + 2:].split()
    return int(f[11]) + int(f[12])


def sample(pids):
    proc, thr = {}, {}
    for pid, pcomm in pids:
        try:
            proc[pid] = (pcomm, ticks(f"/proc/{pid}/stat"))
            tids = os.listdir(f"/proc/{pid}/task")
        except OSError:
            continue
        for tid in tids:
            base = f"/proc/{pid}/task/{tid}"
            try:
                comm = open(f"{base}/comm").read().strip()
                status = open(f"{base}/status").read()
            except OSError:
                continue
            sw = 0
            for line in status.splitlines():
                if line.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")):
                    sw += int(line.split()[1])
            try:
                ns = int(open(f"{base}/schedstat").read().split()[0])
            except (OSError, ValueError, IndexError):
                ns = 0
            thr[(pid, int(tid))] = (pcomm, comm, sw, ns)
    return proc, thr


def memory(pid):
    """(PSS kB, RSS kB, peak RSS kB) of a process; zeros when it is gone."""
    pss = rss = hwm = 0
    try:
        for line in open(f"/proc/{pid}/smaps_rollup"):
            if line.startswith("Pss:"):
                pss = int(line.split()[1])
            elif line.startswith("Rss:"):
                rss = int(line.split()[1])
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmHWM:"):
                hwm = int(line.split()[1])
    except OSError:
        pass
    return pss, rss, hwm


secs, label = float(sys.argv[1]), sys.argv[2]
pids = procs()
pa, ta = sample(pids)
t0 = time.time()
time.sleep(secs)
pb, tb = sample(pids)
dt = time.time() - t0
# Processes started during the window (workers, plugin hosts) count for memory.
mem = {}
for pid, pcomm in procs():
    m = mem.setdefault(pcomm, [0, 0, 0, 0])
    for i, v in enumerate(memory(pid)):
        m[i] += v
    m[3] += 1
per = {}
for pid, (pcomm, t1) in pb.items():
    if pid in pa:
        v = per.setdefault(pcomm, [0, 0, 0, 0])
        v[0] += t1 - pa[pid][1]
        v[3] += 1
agg, born = {}, 0
cpu_ns = {}
for key, (pcomm, comm, sw, ns) in tb.items():
    if key not in ta:
        born += 1
        continue
    k2 = (pcomm, comm.rstrip("0123456789-"))
    cpu_ns[k2] = cpu_ns.get(k2, 0) + ns - ta[key][3]
    d = sw - ta[key][2]
    per.setdefault(pcomm, [0, 0, 0, 0])[1] += d
    per[pcomm][2] += 1
    k = (pcomm, comm.rstrip("0123456789-"))
    a = agg.setdefault(k, [0, 0])
    a[0] += d
    a[1] += 1
print(f"== {label}: window {dt:.0f} s, processes {[f'{p}:{c}' for p, c in pids]}")
tc = ts = 0
for pcomm, (dtk, ds, n, np) in sorted(per.items(), key=lambda kv: -kv[1][1]):
    tc += dtk
    ts += ds
    m = mem.get(pcomm, [0, 0, 0, 0])
    print(f"  {pcomm:16s} procs {np} threads {n:3d} cpu {100.0 * dtk / HZ / dt:6.3f}%  wakeups/s {ds / dt:8.2f}"
          f"  pss {m[0] / 1024:6.1f} MB rss {m[1] / 1024:6.1f} MB peak {m[2] / 1024:6.1f} MB")
for pcomm, m in sorted(mem.items()):
    if pcomm not in per:
        print(f"  {pcomm:16s} procs {m[3]} (started in the window)  pss {m[0] / 1024:6.1f} MB rss {m[1] / 1024:6.1f} MB")
tp = sum(m[0] for m in mem.values()) / 1024
tr = sum(m[1] for m in mem.values()) / 1024
np_ = sum(m[3] for m in mem.values())
print(f"  TOTAL cpu {100.0 * tc / HZ / dt:6.3f}%  wakeups/s {ts / dt:8.2f}  pss {tp:.1f} MB rss {tr:.1f} MB"
      f"  procs {np_}  threads born in window and alive at end: {born}")
print("  by thread name:")
for (pcomm, comm), (d, n) in sorted(agg.items(), key=lambda kv: -kv[1][0]):
    if d:
        print(f"    {pcomm:15s} {comm:22s} x{n:<3d} wakeups/s {d / dt:8.3f}")
print("  thread cpu (schedstat, us per second):")
for (pcomm, comm), ns in sorted(cpu_ns.items(), key=lambda kv: -kv[1])[:12]:
    if ns:
        print(f"    THREADCPU {label} {pcomm}/{comm} {ns / 1000.0 / dt:9.1f}")
if os.environ.get("WAKEUPS_TIDS"):
    print("  by thread:")
    for (pid, tid), (pcomm, comm, sw, _ns) in sorted(tb.items()):
        if (pid, tid) in ta and sw - ta[(pid, tid)][2]:
            print(f"    {pcomm:15s} pid {pid:<8d} {comm:22s} tid {tid:<8d} wakeups {sw - ta[(pid, tid)][2]}")
daemon = mem.get("veer", [0, 0, 0, 0])
plugins = [0, 0]
for pcomm, m in mem.items():
    if pcomm.startswith("veer-plugin"):
        plugins[0] += m[0]
        plugins[1] += m[3]
print(f"RESULT {label} cpu_pct={100.0 * tc / HZ / dt:.3f} wakeups_per_s={ts / dt:.2f} pss_mb={tp:.1f} rss_mb={tr:.1f}"
      f" daemon_pss_mb={daemon[0] / 1024:.1f} daemon_peak_mb={daemon[2] / 1024:.1f} plugin_pss_mb={plugins[0] / 1024:.1f}"
      f" plugin_procs={plugins[1]} procs={np_} threads={sum(v[2] for v in per.values())}")
