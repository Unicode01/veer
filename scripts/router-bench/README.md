# Router comparison bench

Measures Veer against other Linux router setups on one box, with the same
topology, generators and traffic for every router under test (DUT). First
used on 2026-12-11 for Veer 1444279 against iptables, nftables, nftables
flowtable and OpenWrt 25.12 (fw4, pppd).

## Topology

Each case runs in a fresh private network and mount namespace
(`crates/veer-app/tests/gocompat/netns_wrap.sh`, under flock
`/root/.veer-fw.lock`); that namespace is the router. Two named namespaces
inside it hold the client and the server:

```
cli eth0 192.168.1.100 --veth-- lan0 [br-lan 192.168.1.1] ROUTER wan0 --veth-- srv eth0
ipoe : wan0 203.0.113.2/24 <-> 203.0.113.1/24, 8.8.8.8 on srv lo
pppoe: PPPoE client on wan0 <-> accel-ppp (kernel-mode BRAS) in srv, 198.18.0.2 <-> 8.8.8.8
```

Every generator talks from `cli` to 8.8.8.8 in `srv`, so all traffic crosses
the router, its NAT and (for pppoe) the PPPoE encapsulation.

## Routers under test (`rb.sh <dut> <wan> <out>`)

| dut | what |
|---|---|
| plain | routing only, no NAT, no firewall (floor; the server routes the LAN back) |
| ipt | iptables-legacy: stateful FORWARD (policy DROP) + MASQUERADE (+ TCPMSS clamp on pppoe) |
| iptnft | the same rules through iptables-nft (Debian 12's default `iptables`) |
| nft | nftables inet table: the same policy, masquerade, MSS `rt mtu` on pppoe |
| nftft | nft + software flowtable over lan0 and wan0 (`flow add @ft` for TCP/UDP) |
| owrt | OpenWrt (official x86-64 rootfs, procd as PID 1 of a PID namespace, chrooted) with its default fw4 firewall; pppoe through OpenWrt's own pppd/netifd |
| owrtft | OpenWrt with `flow_offloading '1'` (fw4 software flowtable) |
| veer | Veer with lan_core (egress NAT through `apply_network`); pppoe through pppoe_client + wan_core (segmented_veth handoff) |

Non-Veer, non-OpenWrt pppoe cases use pppd's `rp-pppoe.so` (kernel PPPoE).
OpenWrt hardware flow offloading needs a NIC that offloads; it does not
apply on veth.

## Tests (`rbmeasure.py`)

idle CPU/wakeups/PSS of the router's processes; iperf3 TCP 1 stream and
4 processes x 2 streams up and down; iperf3 UDP 64 B frames (one and two
senders, unlimited) and 1400 B; UDP 64 B at a fixed 100 kpps with host CPU
and softirq ns per forwarded packet; netperf TCP_RR latency percentiles idle
and under two TCP uploads; new TCP connections/s and new UDP flows/s
through the NAT (the Go perf driver's helper, 40000 connections, 16 at a
time). See the docstring of `rbmeasure.py` for the details of each.

On veth the whole forwarding path runs in NET_RX softirq on the sender's
CPU, so the per-packet cost of a router shows best in `softirq_ns_per_pkt`
at a fixed rate compared with `plain`; bulk TCP with GSO/TSO is mostly bound
by the endpoints.

## Running

1. Box setup, once (Debian 12, root): `sh setup-box.sh` (it runs
   `scripts/qos-box/ppp-setup.sh`).
2. Build the Go driver on a dev machine:
   `GOOS=linux GOARCH=amd64 sh crates/veer-app/tests/gocompat/go_driver_build.sh app.test`.
3. Stage everything in one directory on the box, e.g. `/dev/shm/rb`:
   `rb-run.sh rb.sh rbmeasure.py owrt.sh`,
   `crates/veer-app/tests/gocompat/netns_wrap.sh`, `app.test`, the `veer`
   binary and a `plugins/` directory holding at least `lan_core`,
   `wan_core` and `pppoe_client` (the release package's `plugins/`).
   rb.sh's defaults: `RB_VEER=/dev/shm/rb/veer`,
   `RB_PLUGINS=/dev/shm/rb/plugins`, `RB_GODRV=/dev/shm/rb/app.test`,
   `RB_OWRT_TGZ=/root/owrt/rootfs.tar.gz`.
4. Run detached (one round of all 15 cases takes about 50 minutes):

   ```sh
   cd /dev/shm/rb && setsid nohup sh rb-run.sh /root/rb-out 3 \
     "ipoe:plain ipoe:ipt ipoe:iptnft ipoe:nft ipoe:nftft ipoe:owrt ipoe:owrtft ipoe:veer \
      pppoe:plain pppoe:ipt pppoe:nft pppoe:nftft pppoe:owrt pppoe:owrtft pppoe:veer" \
     >/root/rb-out.log 2>&1 </dev/null &
   ```

   Shorter smoke: `RB_SECONDS=3 RB_IDLE_SECONDS=5 RB_SETTLE=2 RB_CONNS=2000`.
5. Summarise: `python3 rbreport.py /root/rb-out/results.jsonl --md summary.md --json summary.json`
   (medians over rounds, with the lowest and highest round).

6. Optional cross-check of port forwarding (DNAT) with the release gate's
   Go perf matrix (`TestDataplanePerfMatrix`: iptables, nftables,
   nftables-flowtable against Veer's TC engine, its own topology and
   client): `sh dnat.sh /root/rb-dnat 2`, then
   `python3 dnatparse.py /root/rb-dnat/*.log`.

Each case leaves `setup-<dut>-<wan>-r<round>.log` and
`work-<dut>-<wan>-r<round>/` (daemon logs, API responses, rulesets) in the
output directory; `env.txt` records the kernel, CPU and tool versions.
`RB_CAPTURE=1` adds a tcpdump of the PPPoE control frames on wan0,
`RB_ACCEL_LOG=5` a verbose accel-ppp log.

rb-run.sh raises `nf_conntrack_max` to 524288 (hash 65536) for the run and
restores both afterwards; it loads the PPP and netfilter modules it needs.
It prints the host's links, rules and namespaces and any leftover process
at the end: both should be as before the run.

## Known limits

- veth only: no NIC, driver, IRQ or XDP-native effects; numbers are
  relative, for the same box.
- Veer's pppoe case dials with pppoe_client's default timeouts. Builds
  before fa6582e failed that dial against accel-ppp (found by this bench,
  2026-12-11); the 2026-12-11 report used `timeout_ms` 4000, which on
  fa6582e and later leaves about one dial in ten waiting for the 20 s
  action deadline (see the comment in rb.sh). `RB_PPPOE_OPTS` adds
  profile fields.
- `uconns` opens RB_CONNS UDP flows to one server port. Veer's default
  kernel NAT window is 20000-32767 (the pool less the host's ephemeral
  ports), 12768 ports. Builds before 9094156 lost flows once one server's
  window was full and the client's port was taken (the client picks from
  1024-65000 here), so the 2026-12-11 report took the UDP rate from a
  second pass with `RB_TESTS=uconns RB_CONNS=10000` for every router;
  9094156 passes the default 40000 flows.
- The OpenWrt container (owrt.sh) has its own PID and UTS namespaces and a
  read-only `/proc/sys` except `/proc/sys/net`, as LXC's proc:mixed:
  without that, OpenWrt's boot sets the host's name and global sysctls
  (kernel.panic, kernel.core_pattern, fs.suid_dumpable,
  vm.min_free_kbytes).
