# Device Table

English | [简体中文](DEVICES.zh-CN.md)

Status: 2c (the device table in the dataplane, with endpoints for speed limits and blocking per device) is done, see sections 1 to 5; the device list (4a) is in section 6; the devices page (4b) in section 7; speed limits, blocking and fixed IPs on the page (4c) in section 8; deleting the records of offline devices (one by one, in bulk, and automatically by days offline) in section 9; names given to devices in section 10.

## 1. Goal and scope

A device is one machine on the LAN, told apart by its MAC address. The device table lets the core dataplane do three things per device:

- Counting: how many bytes and packets each device sent and received, and how many packets were dropped.
- Speed limits: one upper limit for upload and one for download per device; packets beyond it are dropped.
- Blocking: all traffic of the device is dropped.

It covers the traffic of devices that goes to the Internet through the router and comes back: IPv4 through egress NAT on the TC engine, and IPv6, which the kernel routes (section 2.8). The following is not counted, limited or blocked:

- IPv4 packets that egress NAT does not translate: those with IP options, and protocols other than TCP, UDP and ICMP. They leave with the device's internal address, so no answer comes back.
- Traffic of port forwards to a device, and traffic between a device and the router itself (DNS, DHCP, the panel).
- Traffic between devices, also when the router carries it from one LAN to another.
- Traffic on interfaces without an Ethernet header on the LAN side (tunnel interfaces), where there is no MAC.
- Traffic on the XDP engine. While the device table is on, egress NAT items are not given to the XDP engine (section 3.5).

The device table is a load-time setting and off by default. When it is off the dataplane has no code for it and the three maps have just one entry each.

## 2. Dataplane

### 2.1 The switch

`forward_load_terminals` in `forward-tc-bpf.c` is folded into a constant by the loader before loading, like `forward_load_traffic_stats`: when it is off, every branch under `FORWARD_TERMINALS_ON` is dead code before verification.

### 2.2 The device number in connection entries

`flow_value_v4` had 4 bytes of padding at offset 28, now called `terminal`: the index of the connection's device in the `terminals` table, with 0 meaning none. The size of the entry and the offsets of the other fields do not change, and every writer has always written these 4 bytes as 0, so a hot update between old and new daemons takes over the connection table as usual, without copying.

The forward and the reply entry of an egress NAT connection both carry this number, so the reply does not have to look up the device by address.

### 2.3 Three maps

| map | Type | key | value | Written by |
|---|---|---|---|---|
| `terminal_ids` | hash | MAC (6 bytes + 2 bytes of padding) | device number `u32` | userspace |
| `terminals` | array | device number | `flags` (bit 0 = blocked) and one limiter each for upload and download | userspace writes the configuration, the dataplane advances the limiter's clock |
| `terminal_stats` | per-CPU array | device number | bytes, packets and dropped packets for upload and download | dataplane |

Number 0 is kept for "no device", so there are at most 4095 devices. The key is the MAC only, without the interface: a machine that moves to another LAN is still the same device.

### 2.4 How a connection gets its number

- **New connections**: before a NAT port is chosen, the packet's source MAC is looked up in `terminal_ids` and the result written into the forward entry; the reply entry copies it from there.
- **Existing connections**: whenever the forward direction takes the full path (once per fast path window, that is once per second) `terminal_ids` is looked up again, and when the result differs from the entry, both the forward and the reply entry are changed (for symmetric and full cone NAT alike). A connection therefore always follows `terminal_ids` within a second: connections made before userspace registered the device get their number, and connections whose number userspace took back let go of it.

Packets that hit the flow cache and reply packets do not look at `terminal_ids`; they only read the number in the entry.

A connection with only download traffic and no upload packets for a long time never gets to that second lookup. TCP has ACKs, so it is not affected; a UDP flow that only receives keeps the old number until it sends its next upload packet. For this reason userspace does not reuse a number right after taking it back (section 3.2).

### 2.5 What is done per packet

For every packet of the forward direction (upload) and the reply direction (download), before rewriting and forwarding:

1. Number 0: let it pass and do nothing.
2. Get the entries of `terminals` and `terminal_stats` by number (two array lookups).
3. The block flag is set: drop and count the dropped packet.
4. This direction has a limit: decide as in section 2.6; over the limit, drop and count the dropped packet.
5. Pass: add the bytes and packets.

Bytes and packets are counted as they are on the wire. A large GSO packet counts as the segments it is split into: packets (and drops) go up by the number of segments, and the bytes are the IP bytes after every segment has its own IP and layer 4 header. The number of segments is the kernel's `gso_segs`; a large packet from a virtual machine's card does not have that number yet, so the payload length is divided by `gso_size`, rounded up.

This step is on the path by which each packet finally leaves, and is done once per packet: in the two functions for new connections (before the port is chosen, because the code after it has to be verified again for each port attempt); for the forward direction of existing connections, on the fast path shared by the dispatcher and the forward function once it is certain that it will send, and on the full path for packets that fall back to it (for both symmetric and full cone NAT); in the reply function; and on the forward and reply fast paths of the flow cache.

Only the first fragment of an IPv4 datagram has the ports that tell its connection. The later ones count into the device the record of the first one names (`tc_fragments_v4`: by the source MAC for an upload, by the number in the reply entry for a download) and pass the same limiter. When the first one is dropped, because of a block, a limit, an exit that is down or a NAT that has no port for it, the later ones are dropped with it: the kernel would forward them without NAT. They count as dropped packets of a device that is blocked or has a limit in that direction.

The acceptance of 4b found a gap. In every fast path window, the first packet after the full path had refreshed the entry was sent by the dispatcher on the fast path without being counted (one upload packet per connection per second, so the lower the rate the larger the error, about 0.4% at 3 Mbit/s). The full path of existing full cone connections did not count either, and two packets per connection per second could slip through a block. Both are fixed, and the root tests `root_device_table_counts_every_packet_across_fast_path_windows_*` check both kinds of NAT packet by packet.

### 2.6 The limiter

The limiter is a virtual clock without locks, one per device and direction:

- `cost_q16`: how many nanoseconds a byte is worth at this rate, with 16 fractional bits; 0 means no limit.
- `tat_ns`: the time at which the bytes already let through are "paid off" at the limited rate.
- `burst_ns`: how far `tat_ns` may be ahead of the current time, that is the burst.

When a packet arrives and `tat_ns` is not later than now, the limiter is idle and is set to "now + the time of this packet"; when the lead is more than `burst_ns` the packet is dropped; otherwise the packet's time is added atomically. When two CPUs let a packet through at the same time, both times are added; when the write that starts the limiter again after it was idle races with a concurrent addition, one packet may not be counted, which is accepted.

The limiter reads the time itself, and only when this device really has a limit in this direction (it reads the same clock as the rest of the dataplane: on kernels 5.11 and later the coarse clock, a few nanoseconds each time). It does not use the clock value the path already has: the fast path of the flow cache would then have to keep that value until the limit check, the compiler would push other values onto the stack for it, and these stack accesses would remain when the device table is off (see section 5).

### 2.7 Verifier budget

The core programs are closest to the verifier's limit on 5.15, so the budget was tested first: one build each with clang 14, 18 and 21, loaded on 6.12, 5.10.0-32, 5.15.0-25 and 5.15.0-203, with traffic statistics on and off and the device table on and off. The results are in section 5.

### 2.8 IPv6

The core programs forward no IPv6 of the LAN: there is no NAT for it, and the kernel routes it. Two small programs of their own, `device_ingress_v6` and `device_egress_v6`, therefore see it where it passes the LAN interface, one for each direction. For a bridge they are on the bridge, not on its ports, so traffic between two ports never meets them.

- The device is found by its MAC (the source for an upload, the destination for a download), and what is done per packet is that of section 2.5 with the same maps: a device has one total and one limit for IPv4 and IPv6 together. Bytes are the IPv6 bytes on the wire.
- When the address on the other side is a local one, the packet is left alone. `terminal_local_nets_v6` (an LPM trie) holds link-local and multicast addresses, the router's own addresses, every network the main routing table reaches through a LAN interface of section 3.2 (a tunnel too), those behind another router there included, and the networks the router has an address in on other interfaces, except its uplinks: the exits of the egress NAT items and the interfaces of the IPv6 default routes. The daemon writes it before the programs are attached, and again within a second when an address of the router or a route of the main table changes. It has room for 1024 networks, not counting those inside another one; the log says when some do not fit, and those count as the Internet.
- The filters are at priority 9. The one for downloads takes IPv6 only. The one for uploads takes every protocol and its program leaves what is not IPv6 at once, because a filter for IPv6 does not see frames with a priority tag (VLAN 0), which the kernel then takes for untagged ones. The programs of the core are the same bytes with and without them.
- They are loaded and attached only while the device table is on (`crates/veer-app/src/kernel_device_v6_linux.rs`), on the interfaces of section 3.2 that have an Ethernet header, and replaced in place by a hot restart. When this fails the log says so, and IPv4 is not affected. The daemon looks every 15 seconds whether they are still there and puts them back, for example after another program has cleared the interface's qdisc.
- A version of Veer from before these programs does not know the filters: after a hot restart back to one, they would keep the last limits and blocks for IPv6. Before that, set `device_table` to `false` and restart this version, or stop the service as usual; afterwards, `tc filter del dev <LAN interface> ingress pref 9` and the same with `egress` remove them.
- A bridge with one of them on its egress keeps its direct ports: the packets the core sends straight to a member port are IPv4, or come from an address of the router.

The number of connections per device (`GET /api/devices?connections=1`) stays that of IPv4, because the kernel's IPv6 routing keeps no connections.

## 3. Host

### 3.1 The switch

`device_table` in `config.json` (a boolean, `false` by default). The daemon reads it at start; a change takes effect after a restart. The switch is not part of the compatibility token of hot updates: the layout of the connection table has not changed, a hot update takes over connections as usual, and old connections get their number within a second (section 2.4). The switch is part of the object hash, so the programs are loaded again.

When it is off: `terminal_ids`, `terminals` and `terminal_stats` are created with one entry each; nothing is subscribed or registered; `GET /api/devices` returns `enabled: false`; writing a policy returns 409.

`GET /api/kernel/runtime` gets `device_table`: whether the device table is enabled in the configuration (not that the TC dataplane has been loaded successfully); the field is left out when it is off.

### 3.2 Registration

LAN interfaces are the `parent_interface` of the enabled egress NAT items. The neighbour entries on these interfaces (IPv4 and IPv6, with a unicast link-layer address and a state other than INCOMPLETE and FAILED) are the devices: the daemon reads them once at start and then follows neighbour events. A MAC with a policy (a limit or a block) is always registered, whether it is in the neighbour table or not.

Registering a device assigns a number, writes `terminals[number]` with its policy and then writes `terminal_ids[MAC]`. The order must not be reversed: for a number that appears in `terminal_ids`, `terminals` must already hold this device's content.

Assigning numbers:

- Numbers that were never used come first (from 1).
- When all have been used, devices are reclaimed: those without a policy that have not been seen for the longest time. First `terminal_ids` is deleted, then `terminals` and `terminal_stats` are cleared, and the number goes to the end of the free queue. Reclaiming keeps `DEVICE_RECYCLE_RESERVE` (16) numbers in the free queue besides the one needed right now: the first time numbers run out 17 are reclaimed at once, and after that one for each newly registered device.
- Numbers are reused from the head of the free queue, so a number just reclaimed is reused only after 16 more registrations, which gives connections with only download traffic time to let go of it.
- For a newly registered device, `terminal_stats` of its number is cleared first. It is not cleared for devices read back from the database: connections that survived a hot update are already counting on these numbers.
- When all 4095 devices have a policy, writing a new policy returns 507, and new devices from neighbour events are not registered.

A neighbour entry that disappears does not reclaim its device: the kernel recycles its neighbour table often anyway, and the device's counters and number should stay.

The "last seen" time is kept in memory: the time of neighbour events, and the time when reading the counters showed that they had moved.

### 3.3 Persistence

The core database gets a table `devices` with the MAC as the primary key: the number, upload limit, download limit, block, six totals, and the first and last time seen.

It is written at two times only:

- When a policy changes, its row is written at once.
- When the daemon exits normally (including a hot update), the numbers, totals and times of all devices are written in one transaction.

There are no periodic writes, so no disk I/O while idle. A crash of the daemon loses the counts since the last save and the numbers of new devices, but no policies.

The table is read at start: numbers stay (a row whose number is out of range or a duplicate gets a new number when it has a policy, and is dropped when it does not), and the totals become the base; the API returns the base plus the numbers in `terminal_stats` of this run. Numbers stay the same so that the numbers in the entries of connections that survive a hot update still point to the same device.

During a hot update the old programs are still handling packets on the old maps, and the counts of that time (a few hundred milliseconds) are not carried to the new process; limits and blocks are still enforced by the old programs during that time.

When the TC set is rebuilt within one process, the three maps are carried over as they are. When the set gets new maps, the counts of the old maps are added to the base and all devices are written into the new maps with their numbers.

The new maps are written before the new programs are attached: each time the TC engine has built a new set, it first hands it to the device table to fill and then attaches the programs. After the daemon starts or a hot update, devices with a policy are therefore handled by it from the first packet, without a time in which the programs run and the maps are still empty. After every reconcile and before every API call the map IDs are compared once more as a safety net.

When the `devices` table cannot be read at start, saving at exit writes row by row and does not clear the existing rows, so that policies that could not be read are not deleted.

### 3.4 Parameters of a limit

Rates in the API are in kbit/s, from 1 to 10,000,000, with 0 meaning no limit. What is written into the dataplane is:

- `cost_q16 = (8,000,000 << 16) / kbps`.
- `burst_ns`: `DEVICE_LIMIT_BURST_MS` (400) milliseconds at that rate, but no less than the time of `DEVICE_LIMIT_BURST_BYTES` (65536) bytes. Both constants are in userspace.

Why the burst is 400 milliseconds: the limit works by dropping packets, and after a whole batch has been dropped a TCP sender waits for the retransmission timeout (at least 200 milliseconds on Linux, 300 on Windows) before sending again. In that time the limiter can save up no more credit than the burst. With a burst shorter than the timeout, part of that pause is wasted and the throughput is clearly below the setting. The measurements are in section 5: with a round trip of 0.1 milliseconds and a limit of 10 Mbit, 100 milliseconds reached only 49%–88% of the setting, 200 milliseconds 94%–99%, and 400 milliseconds 99%–101%; with a round trip of 20 milliseconds, everything from 50 milliseconds on was above 96%.

The price is that after being idle a device can send 0.4 seconds' worth of the limit at line speed (500 KB at 10 Mbit) before it is held to the setting.

The limit counts IP bytes on the wire, so the useful TCP throughput (without IP and TCP headers) is about 3.5% below the setting.

When a policy changes, `tat_ns` is set to zero and the limiter starts from idle.

### 3.5 With the XDP engine

The XDP engine has its own connection table and programs, without the device table. While `device_table` is on, egress NAT items are not given to the XDP engine and fall back to TC, with the reason stated. The XDP engine is not enabled by default anyway.

### 3.6 Pacing

A limit that drops sends what it lets through at line speed, and a TCP sender over it loses whole batches. On Linux 5.18 and later the limit of a direction can pace instead: a packet that is ahead of the clock gets `tat_ns` as its departure time (`bpf_skb_set_tstamp`, a delivery time on the monotonic clock, which a redirect keeps), and fq on the interface it leaves by holds it until then (Earliest Departure Time). Only a packet more than the horizon ahead is dropped, so the device's traffic waits in a short queue at the rate of the limit instead of being dropped.

A direction is paced when fq is the root qdisc of every interface it leaves by, or mq is and every queue of it has fq. A VLAN without a queue of its own (noqueue, the default) counts by the interface below it:

- Download leaves by the LAN interfaces. A bridge's packets leave by its ports, so every port needs fq.
- Upload leaves by the `out_interface` of the egress NAT items of these LAN interfaces and of the egress targets. An item without `out_interface` leaves by the route, and then upload is not paced. IPv6 is not looked at: when it leaves by another interface than these, that one needs fq as well, or the limit for IPv6 uploads drops with a burst of only the horizon and stays somewhat below its rate (section 5.3).

Other qdiscs ignore the departure time and send the packet at once, so such a direction keeps the dropping limit of section 3.4. With PPPoE through `pppoe_client` the egress NAT sends to the plugin's own interface, whose hook puts the frames on the physical port: upload is paced when the physical port (for a VLAN without a qdisc of its own, its parent) has fq. The plugin says which port that is in its `hook_bindings` (pppoe_client 1.13.8); another plugin that sends frames on in a hook can do the same (`output_interface`, `docs/PLUGIN.md`).

The daemon looks again after each dataplane reconcile, when a root qdisc comes, goes or changes, and on link events (a port joins or leaves a bridge). When the paced directions change, it logs them and writes every device with a limit again, which also starts its limiter from idle.

A paced limit writes the horizon as `burst_ns`: `DEVICE_PACE_HORIZON_MS` (50) milliseconds at the rate, but no less than the time of `DEVICE_PACE_HORIZON_BYTES` (16384) bytes. That is the longest the device's packets wait in fq; fq keeps departure times per flow, so other devices' flows do not wait for them. The device's own flows share its queue: while it is loaded, its other traffic waits about as long as the horizon (section 5.5).

The load-time setting `forward_load_terminal_pacing` is on when the device table is on and the kernel lets TC programs call `bpf_skb_set_tstamp`; it is part of the object hash. Off, the call is never verified and the programs work as in section 2.6.

`GET /api/devices` reports it as `pacing`: `available` (the setting), `upload` and `download` (the direction is paced now).

To pace a direction, give its interfaces fq: the `qos` plugin does it with "Queue packets over a device limit instead of dropping them" ([section 6 of its design](plugins/qos/DESIGN.md)), or by hand, for example `tc qdisc replace dev eth0 root fq`; `sysctl -w net.core.default_qdisc=fq` makes it the default of interfaces created later.

## 4. API

Reads work in read-only mode, writes return 423.

### `GET /api/devices`

```json
{
  "enabled": true,
  "capacity": 4095,
  "devices": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "interface": "br-lan",
      "addresses": ["192.168.1.50", "fe80::a8bb:ccff:fedd:eeff"],
      "upload_bytes": 18234112,
      "download_bytes": 902113280,
      "upload_packets": 91200,
      "download_packets": 640100,
      "upload_dropped": 0,
      "download_dropped": 312,
      "upload_kbps": 0,
      "download_kbps": 10000,
      "blocked": false,
      "first_seen": "2026-12-13T02:10:00Z",
      "last_seen": "2026-12-13T03:41:07Z"
    }
  ],
  "pacing": { "available": true, "upload": true, "download": false }
}
```

`interface` and `addresses` come from the current neighbour table and are empty when the device is offline. The counters are totals (section 3.3). `upload_kbps` and `download_kbps` being 0 means no limit. With the device table off, `enabled` is `false` and `devices` lists the devices and policies stored in the database, with the counters saved last.

### `PUT /api/devices/{device}/policy`

`{device}` is a MAC address (`aa:bb:cc:dd:ee:ff`, upper or lower case, also with `-` as the separator) or an IP address, which is resolved to a MAC with the current neighbour table of the LAN interfaces; the policy is stored for the MAC and follows the device when its address changes.

```json
{ "upload_kbps": 0, "download_kbps": 10000, "blocked": false }
```

It replaces the policy as a whole: fields left out are 0 or `false`. On success it returns the object of the device (as above). Errors:

| Status | Case |
|---|---|
| 400 | The MAC or IP is malformed, a rate is out of range, or the MAC is not a unicast address |
| 404 | The IP is not in the neighbour table of any LAN interface |
| 409 | The device table is not enabled |
| 507 | The device table is full and every device has a policy |

The policy takes effect at once: the block and the limits are written into `terminals`, and the next packet of an existing connection is handled by the new policy. Blocking also evicts the device's connections, and the response then has `evicted` (4c, section 8.2).

### `DELETE /api/devices/{device}/policy`

Clears the device's limits and block and keeps the device and its counters; on success it returns the object of the device. It returns 404 when the device does not exist and 409 when the device table is not enabled.

Deleting the record of a device, cleaning up offline devices and the settings of the automatic cleanup are three more endpoints, see section 9.

Both writes check the format of `{device}` and of the body first (400) and then whether the device table is enabled (409).

## 5. Tests and acceptance (2c)

Criteria: the whole verifier matrix passes; a device limited to 10 Mbit measures 9–10.5 Mbit and other devices are not affected; the BPF time per packet grows by ≤ 8% when it is on and does not differ when it is off.

Result: the first three are met. "Does not differ when it is off" is not fully met: off, it costs 1.7% (download) to 2.5% (upload) more per packet, about 6 to 8 nanoseconds, see 5.4.

### 5.1 Verifier matrix

clang 14, 18, 21 × kernels 6.12.117, 5.10.0-32, 5.15.0-25, 5.15.0-203 × traffic statistics off and on × device table off and on: 48 combinations with 34 programs each, all pass. The loader folds 405 reads of settings per object (356 for traffic statistics, 49 for the device table).

The largest number of verified instructions is `forward_ingress_v4_plugin_post_lookup_continue` with clang 14 on 5.15.0-203 with both on: 546,512 (the limit is 1,000,000); the same combination with the device table off has 545,727. The device table takes less than 0.2% of the budget.

### 5.2 Automated tests

- Windows: all 2264 tests of all crates pass.
- Unit tests on the test machine (6.12): veer_app 1962, veer_sys 69, veer_ebpf 27, veer_store 8, all pass.
- Root tests on the test machine: device table 3 (a connection gets its device number within one fast path window, measured at 1.03 seconds; dropped download packets are counted under a limit; with the table off the three maps have one entry each and traffic flows as usual), egress NAT 11, flow cache 9, giving way 5, all pass. The release check `embedded_kernel_map_abis` (which also looks at the object with the device table) passes.

### 5.3 Acceptance of the limits

`scripts/qos-box/run.sh limit`: devices A and B on the same bridge reach a server through egress NAT, on a link without a limit of its own. All 54 checks pass; the main numbers:

| Item | Result |
|---|---|
| Counting with the card's offloads off: the device's bytes and packets against the interface's counters | 999‰ for both upload and download |
| Counting with the card's offloads on: average bytes per packet | 1492 (large packets count by their segments) |
| A limited to 10 Mbit/s download | 9893 kbit/s |
| A limited to 10 Mbit/s upload | 9862 kbit/s |
| B's rate at the same time (100,033 kbit/s without limits) | 100,033 and 100,032 kbit/s |
| A limited to 1 Mbit/s and 100 Mbit/s download | 990 and 99,091 kbit/s |
| Block | From second 1 to 3 after the flag is set A receives no reply at all, B works, and A's TCP transfer stands still; it goes on after the block is lifted |
| Deleting the policy | Back to line speed; deleting a device that does not exist returns 404 |
| Restarting the daemon | Policies, numbers and counters are kept; the blocked A received no reply during the whole restart (7.3 seconds); 10,014 kbit/s under the limit afterwards |
| Restarting with the device table off | The API returns `enabled: false`, saved devices are still listed, writes return 409, and traffic flows as usual |

The rates are the TCP payload iperf3 reports; the limit counts IPv4 bytes on the wire, about 3.6% more than the payload, so the readings are slightly below the setting.

Before 400 milliseconds was chosen, different bursts were tried (10 Mbit/s, 8 seconds, one and 4 flows, upload and download; the rate reached against the setting):

| Burst | Round trip 0.1 ms | Round trip 20 ms |
|---|---|---|
| 50 ms | 79% to 92% | 96% to 97% |
| 100 ms | 49% to 88% | 97% to 98% |
| 200 ms | 94% to 99% | 98% to 99% |
| 400 ms | 99% to 101% | 100% to 102% |
| 800 ms | 103% to 106% | 106% |

### 5.4 BPF time per packet

`scripts/qos-box/run.sh bpftime`: A first downloads and then uploads over 4 TCP flows of 50 Mbit/s each, with segmentation offloads off at both ends so that the router runs a program once per packet. The time comes from the kernel's program statistics (`kernel.bpf_stats_enabled`): the running time of all TC programs divided by the number of runs. Three daemons were measured in turn over 8 rounds, starting with another one each round, and the median is given. The baseline is an object from the same C code before the device table was added, built with the same compiler (clang 18).

| | Download (ns per packet) | Upload (ns per packet) |
|---|---|---|
| Baseline | 339.8 | 337.3 |
| Device table off | 345.5 | 345.7 |
| Device table on (A and B registered, no limits) | 362.4 | 355.4 |
| On against off | +4.9% | +2.8% |
| Off against the baseline | +1.7% | +2.5% |
| On against the baseline | +6.6% | +5.4% |

The cost of having it on is within 8%. Off is not zero: the noise of this method is about ±1% (two identical programs compared with each other differ by 0.0% to 0.9%), while off against the baseline was −0.3%, +1.0% and +1.7% for download and +4.2%, +3.3% and +2.5% for upload in three separate comparisons.

The cause is not that code of the device table runs. When it is off, each check folds into one instruction that loads a constant and one jump, and the verifier removes the dead code behind it. What is added comes from a different register allocation by the compiler: the code of the device table is in the same functions as the original code, values needed only when it is on take registers too, and so a few values on the original path end up on the stack. On the fast path of the flow cache, about 340 instructions run from entering the program to forwarding; the reply direction has 6 more and the forward direction 10. Measured per program, the reply fast path taken by download data packets is +0.3% (no difference, in effect), the forward fast path taken by upload data packets +2.8% (about 8 nanoseconds), and pure ACKs, 5% of the packets, which take the full path, +3% to +8% (this number varies a lot between measurements).

What was tried:

- Letting the limiter read the clock itself, so that the fast path does not have to keep the clock value until the limit check (section 2.6). Adopted: the difference for download went from +1.5% to +3.9% down to within the noise, and upload came down by about 1 percentage point.
- Marking the switch as "probably false": no change.
- Compiling the fast path function twice (with and without the device table) and choosing by the switch: no change, because both are still in the same program and the register allocation affects both.

To have exactly the baseline's instructions when it is off, the code with the device table could not be compiled into the same programs as the original code. The entry program of the flow cache contains not only the fast path but, inlined, the functions for existing connections, which also check the device table, so a whole second object without the device table would be needed, chosen by the switch when loading: about 8 MB more in the binary, and the opposite of "one object per engine, with settings folded at load time". This step was not taken.

### 5.5 Acceptance of pacing

The `pace` part of `scripts/qos-box/run.sh limit` (Linux 6.12): A is limited to 10 Mbit/s in both directions and runs 4 TCP flows next to B's 100 Mbit/s, first without fq (the limit drops), then with fq at the root of the bridge's two ports and of the WAN interface. A pings the server meanwhile. Then fq is taken away again, one interface at a time, and the limit drops again. All 70 checks of `run.sh limit` pass. The main numbers (download and upload):

| | Dropped over the limit | Paced |
|---|---|---|
| A's rate (TCP payload) | 9863 and 9889 kbit/s | 9654 and 9656 kbit/s |
| Retransmissions of A's senders in 15 seconds | 3880 and 3524 | 122 and 131 |
| Packets of A dropped by the limit | 3920 and 3706 | 149 and 177 |
| A's ping while loaded (median) | 0.1 and 0.1 ms | 40.8 and 43.2 ms |
| B's rate | 100,033 kbit/s | 100,033 kbit/s |

Paced, the rate is exactly the setting: 9654 kbit/s of TCP payload are 10 Mbit/s of IPv4 bytes on the wire. The limit that drops goes about 2.5% above it, because its burst lets bytes through at line speed after each pause of the sender. At 1 Mbit/s the paced download got 968 kbit/s.

`QOS_WAN=pppoe` runs the same part over a PPPoE session dialled by `pppoe_client`, with fq on the physical port under it. The upload got 9652 kbit/s with 335 retransmissions (3753 when dropped) and a ping of 43.6 ms while loaded: the departure time survives the way through the session's boundary and the encapsulation. All 21 checks pass.

The price is the device's own queue: its TCP flows fill fq up to the horizon, so its other traffic waits there too, about 40 ms with a horizon of 50 ms. Other devices do not wait (fq keeps departure times per flow). Before 50 ms was chosen, 20 ms was tried, on the rig's path and with 20 ms more round trip (download, 15 seconds):

| Horizon | Round trip | A's ping while loaded (median) | Retransmissions, paced against dropped |
|---|---|---|---|
| 50 ms | 0.1 ms | 39.8 ms | 109 against 3625 |
| 50 ms | 20 ms | 61.6 ms | 202 against 1580 |
| 20 ms | 0.1 ms | 15.0 ms | 1067 against 3862 |
| 20 ms | 20 ms | 33.7 ms | 392 against 1414 |

The rate was the same with both, 9648 to 9654 kbit/s. A horizon of 20 ms takes 25 ms off the queue, but TCP loses 3 to 10 times as many packets as with 50 ms.

## 6. The device list (4a)

### 6.1 Goal

`GET /api/devices` lists every LAN device the router knows, whether the device table (`device_table`) is on or not, and plugins get the same list with `devices.list`. The device table itself is still only for counting, limits and blocking: while it is off, the list still has names, addresses, ports and the online state, just with counters of 0 and no way to write a policy.

### 6.2 Sources

There are five, all merged by MAC:

| Source | What it brings |
|---|---|
| The device table (when on), otherwise the devices stored in the database | counters, policy, first and last time seen |
| The neighbour tables of the LAN interfaces (IPv4 and IPv6) | the interface, the addresses, whether it is online |
| DHCPv4 leases (in the memory of each LAN's DHCP service) | the leased address, the expiry time, the host name |
| DHCPv4 reservations (the LAN configuration) | the reserved address, the remark |
| The bridge forwarding tables | the member port of the bridge it is on |

The LAN interfaces of the list are two groups together: the `parent_interface` of the enabled egress NAT items (the group the device table registers from, section 3.2) and the bridges with a DHCPv4 service. What the device table registers does not change; it is still only the first group.

The list is computed on demand: each call reads the neighbour tables once (one dump per LAN interface and address family), the bridge forwarding tables once, and the leases of the DHCP services. There are no permanent threads, timers or caches, and no cost while nobody calls it.

### 6.3 Merging rules

- The set of devices is the union of the unicast MACs that appear in any source, sorted by MAC.
- `interface`, `addresses` and `online` come only from the neighbour tables (entries whose state is not INCOMPLETE or FAILED, as in section 3.2); `online` is true when the device has such an entry on a LAN interface. The IPv4 address and all IPv6 addresses of a MAC (link-local, global unicast, temporary) belong to this one device, with IPv4 before IPv6 in `addresses` and each sorted by address. When a device has entries on two LAN interfaces, `interface` is the one whose name sorts first.
- `port`: when `interface` is a bridge, the member port on which the forwarding table of this bridge learned this MAC (permanent entries and the device's own address filter entries do not count; with several, the one updated last). Empty when it is not a bridge or nothing was learned.
- Leases: only leases that have been acknowledged and have not expired count; an address held in the OFFER phase does not. The MAC of a lease is `chaddr` of the message. When a MAC has several leases (on two LANs, or after changing its client id), the one whose bridge equals `interface` is taken, or else the one that expires last.
- Reservations: when a MAC has reservations on several LANs, the one whose bridge equals `interface` is taken, or else the one whose bridge name sorts first.
- `hostname`: the host name of the chosen lease; when it has none, the non-empty host name of the MAC's other lease that expires last.
- Devices that are not in the device table (known only from neighbours, leases or reservations) have counters of 0 and no policy, and `first_seen` and `last_seen` are empty strings. With the device table on, devices in the neighbour table are registered in it when they are listed (as before); devices that appear only in leases or reservations are not registered and take no number. Writing a policy for one (`PUT`, by MAC) registers it as usual.
- `sources` lists, in a fixed order, where the device comes from: `table`, `neighbour`, `lease`, `reservation`.

### 6.4 Keeping the online state right

The kernel confirms a neighbour entry only when it is used, and the fast paths of the dataplane do not go through the kernel's neighbour layer. So the entry of a device that has left stays STALE, and a device in use may be STALE for a long time too.

Bridges the dataplane is attached to already have a keepalive (at most every 60 seconds it has the kernel confirm STALE entries, see `kernel_bridge_neighbor_keepalive_linux.rs`). The list adds one step: when listing, it has the kernel confirm the STALE entries on the LAN interfaces (in the same way, with `NTF_USE`), at most once in 30 seconds for the whole process. The kernel then probes: an entry that answers goes back to REACHABLE, and one that does not becomes FAILED after about 8 seconds and is no longer online in the list.

So while the page is open (or a plugin polls), a device that left goes offline, and no probes are sent while nobody looks. How long it takes depends on the state of the entry when the device left. When it was STALE already, it is about 8 seconds after the next confirmation (a wait of at most 30 seconds). When it was still REACHABLE (there was traffic just before, such as a lease renewal), the kernel first waits for its reachable time to pass (random between 15 and 45 seconds by default) before it becomes STALE, and then the next confirmation has to come, at most about 85 seconds in all. On the test machine, a device that had just pinged the router went offline 71 seconds after its cable was unplugged (section 6.9). A STALE entry counts as online until the probe has a result, so that idle devices do not flicker.

### 6.5 What a DHCPv4 lease records in addition

A lease used to hold only the address and the expiry time. It now also has:

- The MAC: `chaddr` of the request (the key of a lease is the client id, and `chaddr` only when there is no client id, so it has to be recorded separately).
- The host name: option 12 of the request. Without the NUL at the end it must be valid UTF-8 of 1 to 63 bytes without control characters, otherwise it counts as missing. When a renewal has no option 12, the existing host name is kept.
- Whether it has been acknowledged.

The host name is what the device says about itself and cannot be trusted: the API gives it as it is, and a page may show it only as text; whoever makes a domain name from it has to check it by the rules for domain names.

### 6.6 Leases across restarts

Leases are only in memory. After the daemon restarts (including a hot update) they are empty, and a device appears in the leases again only when it renews (a lease lasts 24 hours and is renewed at half that time); until then its host name is empty. So the leases are saved:

- The core database gets a table `dhcpv4_leases`: bridge, client key (hexadecimal), MAC, address, host name and expiry time (Unix seconds), with the primary key (bridge, client key).
- When the daemon exits normally (including a hot update) it writes all acknowledged leases that have not expired, in one transaction that replaces the whole table. There are no periodic writes, so no disk I/O while idle; a crash of the daemon loses the leases made since the last save, as any restart did before.
- The table is read at start and handed to the DHCP service before it begins to answer: when the service of a bridge is created, the leases of that bridge are loaded. Expired ones are dropped; an expiry time more than 24 hours ahead (the clock has jumped) is cut to 24 hours; when two leases hold the same address, only the one read first is kept.
- A loaded lease is no different from one made at runtime: its address is held until it expires, and a lease that no longer fits after the pool or a reservation changed is replaced by the existing logic at the device's next request.

This also makes the assignment of addresses after a restart more stable: the address of a device that has not renewed yet is not given to another one.

### 6.7 API

Each device object of `GET /api/devices` has these fields in addition to the existing ones:

```json
{
  "mac": "aa:bb:cc:dd:ee:ff",
  "interface": "br-lan",
  "port": "lan2",
  "addresses": ["192.168.1.50", "2001:db8:1::1234", "fe80::a8bb:ccff:fedd:eeff"],
  "online": true,
  "hostname": "printer",
  "lease": { "interface": "br-lan", "address": "192.168.1.50", "expires_at": "2026-12-14T03:41:07Z" },
  "reservation": { "interface": "br-lan", "address": "192.168.1.50", "remark": "Printer" },
  "sources": ["table", "neighbour", "lease", "reservation"]
}
```

- `port` and `hostname` are empty strings when there is none, as is `name`, added later (section 10); `lease` and `reservation` are left out when there is none.
- The meaning of the existing fields does not change: `interface` and `addresses` still come from the current neighbour table and are empty when the device is offline, and `enabled` still says whether the device table is on.
- With the device table off, the list used to have only the devices stored in the database; now it has all devices after merging.
- The device object returned by `PUT` and `DELETE /api/devices/{device}/policy` has the same fields. How `{device}` is resolved when it is an IP address does not change (by the neighbour table).

### 6.8 The plugin method `devices.list`

`devices.list()` returns the same object as `GET /api/devices` (`enabled`, `capacity`, `devices`). It needs the new permission `devices.read`: the list has the MAC, addresses and host name of every device on the LAN, which must not come along with another permission. The SDK contract version goes up by one.

There are no events: a plugin that wants to follow changes calls it when needed. A call causes the probing of section 6.4 (the limit of once in 30 seconds per process counts the API and plugins together).

### 6.9 Tests and acceptance (4a)

Criteria: the three sources lease, reservation and neighbour are merged correctly, and several IPv6 addresses of a device belong to the same item.

#### Acceptance on the test machine

Script `scripts/devices-box` (`run.sh inventory`, about 4 minutes), test machine Debian 12 with kernel 6.12.117, a release daemon with 4a. Topology:

- the LAN `br-lan` of lan_core (192.168.1.1/24, 2001:db8:1::1/64, DHCPv4 on) with the member ports lan0, lan1 and lan3;
- the core managed network `br-m` (192.168.50.1/24, DHCPv4 on) with the member port lan2 and two reservations: the MAC of c2 → 192.168.50.20 (remark printer), and a MAC that does not exist → 192.168.50.21 (remark absent);
- behind each member port a netns with a device with a fixed MAC, using the script's own DHCPv4 client (`dhcpclient.py`, standard library only).

Devices:

- c0 (lan0) has a lease with the host name laptop-a, and two more IPv6 addresses set by hand, 2001:db8:1::a and ::b, from each of which it pings the router once;
- c1 (lan1) has a lease with the host name phone-b and a client id that is not its MAC;
- c3 (lan3) sends only a DISCOVER, gets an OFFER and does not request it;
- c2 (lan2) has a lease with the host name printer-c and should get the reserved address.

The probe plugin is the SDK's echo example with `devices.read` declared; its `host_call` action passes the call on to `devices.list`.

Result: all 53 checks pass, there is no panic in the daemon's log, and afterwards only lo and ens18 are left on the host.

- With the device table off: the list is exactly c0, c1, c2 and the device that has only a reservation, sorted by MAC; c3, which only got an OFFER, is not in it. `enabled` is false.
- c0: on br-lan, port lan0, online; `addresses` has in order the leased IPv4, 2001:db8:1::a, 2001:db8:1::b and after them only the link-local address; host name laptop-a, with the right interface and address of the lease; `sources` is neighbour, lease, without reservation.
- c1: merged by MAC although the client id is not the MAC, port lan1, host name phone-b, and the first address is the leased one.
- c2: on br-m, port lan2, with the reserved 192.168.50.20 leased; the interface, address and remark of the reservation are there; `sources` is neighbour, lease, reservation.
- The device with only a reservation: offline, with empty interface, addresses, port and host name, no lease, counters of 0, an empty `first_seen`, and only reservation in `sources`.
- After a normal stop the table `dhcpv4_leases` has exactly three rows (two bridges, each with MAC and host name). On a cold start with the device table on, the log says "restored 2 of 2 saved lease(s)" (br-lan) and "restored 1 of 1" (br-m), and host names and leases are in the list before any device renews. The three devices in the neighbour table now also have table in `sources` and a `first_seen`; the one with only a reservation is not registered in the device table.
- c0 renews with a message without a host name: the address does not change, and the host name is still laptop-a.
- `devices.list` (through the probe plugin) and `GET /api/devices` return the same devices, host names, interfaces, ports, sources, leases and reservations.
- After a hot restart: the two restored lines appear in the log again, and the list is the same as after the cold start.
- c1 is unplugged (eth0 down in its netns) and listed every 2 seconds: in two runs it showed as offline after 71 and 39 seconds (it had just pinged the router, so its entry was still REACHABLE, see section 6.4); after that it stays in the list with the two sources table and lease and still has its host name.
- One `GET /api/devices` (4 devices, 2 LAN bridges, after the first call): a median of 1.36 ms over 20 calls and a maximum of 1.89 ms (the total time of curl, with HTTP).

#### Automated tests

- Test machine (Linux, root, in private netns):
  - 2021 unit tests of veer_app, 81 of veer_netservice (including `manager_restores_saved_leases_when_the_server_is_created`, which runs on Linux only), 49 of veer_managednet, 9 of veer_store and 13 of db_schema_test, all pass;
  - the privileged tests of veer_netservice and veer_managednet, 4 + 8, pass;
  - the new root test `root_device_inventory_merges_neighbours_and_the_learned_port` passes;
  - related root groups: root_device_table 3, hot_restart 22, root_egress_nat 14, root_plugin_control 5, root_plugin_host 2, root_plugin_lan 2, root_ipv6_assignment 2, root_policy_egress 3, all pass. The Go fixture test of veer_managednet and root_plugin_lan failed the first time because the fixture files and the wan_core plugin were not on the test machine, and passed once they were there.
- Windows: `riir_test --workspace` 2317 pass, 0 fail (2284 before 4a); clippy (`-D clippy::correctness`) passes.

Not run: the plugin gates; the list under the XDP engine (the list does not read the dataplane, only neighbour tables, bridge forwarding tables and the DHCP services, so the engine does not matter).

## 7. The devices page (4b)

### 7.1 Goal

A "Devices" page in the panel shows the list of section 6: name, addresses, MAC, interface and port, live upload and download rates, totals, active connections and online state of every device. It only reads; limits, blocking and fixed IPs are 4c.

Criteria: the rates of 3 devices differ from the actual traffic by ≤ 2%; the connection counts are right; Playwright tests; the additional CPU of the router while the page is open is stated.

### 7.2 Where the data comes from

- Names, addresses, ports, online: `GET /api/devices` (section 6).
- Rates and totals: the counters of the device table (sections 2 and 3), so only with the device table on. The counters are IP bytes and cover the traffic of section 1: IPv4 through egress NAT (the TC engine) and IPv6 the kernel routes.
- Connections: the connections in the dataplane's flow table that carry the number of the device, also only with the device table on.

With the device table off the page still lists the devices; the columns for rates, totals and connections show "—", and at the top of the page there is one quiet note (a neutral background with a small amber dot): the device table is off, these three are not available, and can be seen after turning the device table on (`device_table`) in the configuration file and restarting. The note does not show the name of the configuration field. The number next to "Devices" in the sidebar is the number of devices the router knows; it is read with the other resources when the page loads and on "Refresh" (without counting connections), and on the devices page it is refreshed with the list. The switch needs a restart, so the page has no button for it.

### 7.3 Rates: the time of sampling on the server

The page computes the rates: the difference of the counters of two lists divided by the difference of the two sampling times. Using the time the browser received the response as the denominator would not be accurate (queueing and network jitter would go into it), so the list has one more field:

- `sampled_at_ms`: the time these counters were read, in Unix milliseconds (0 when the device table is off). The counters of all devices in a list are read in one go, with differences in the order of microseconds.

The page remembers the previous counters and `sampled_at_ms` by MAC:

- when the times are less than 1 second apart (two requests close together) the rate is not updated and keeps its value;
- when a counter went down (the daemon changed the base) there is no rate this time;
- when the sampling time is before the last one (the clock of the router was set back) the rates start anew, and there is none this time;
- the first time there is only one sample, the rate shows "—" and appears after the next refresh.

The page follows the panel's existing refresh every 5 seconds (only the current page is refreshed, and it stops while the tab is hidden), so the rates are averages over 5 seconds.

### 7.4 Connections: scanning the flow table on demand

With `GET /api/devices?connections=1`, every device in the device table has `connections` and the list has `connections_sampled_at_ms`. Without this parameter nothing is scanned, and `devices.list` of plugins and other callers work as before.

- How: both banks (the current and the old) of the TC engine's IPv4 flow table are read in batches (`BPF_MAP_LOOKUP_BATCH`, or one by one when the kernel does not have it). Entries whose `terminal` is not 0 and that count as active connections of a rule (the same decision as for the "current connections" of egress NAT: a TCP connection, a UDP 5-tuple and an ICMP echo identifier each count 1) are added up by device number and turned into MACs with the device table. A device that is in the device table but not in the flow table has 0.
- Cache: the result is kept for 5 seconds and used for requests in that time; requests that come at the same time wait for the same scan instead of scanning again. The page refreshes every 5 seconds, so there is about one scan in 5 seconds while it is open and none while it is closed.
- No permanent counting: nothing is added to the dataplane, and the verifier budget does not change.
- The flow table of the XDP engine has no device numbers, so its connections are not counted (the device table is only on TC anyway, section 3.5).

### 7.5 The page

- Place: the last item of the "Network" group in the navigation on the left, address `#devices`.
- A row of numbers at the top: online / all devices, total upload and download rate, total connections.
- Columns of the table: device (the name it was given (section 10), or the host name, or the remark of the reservation, or "Unnamed"; the MAC in the line below), addresses (the first one, the others folded into "+N", all of them on hover), interface (interface · port), upload, download, total (↑ / ↓), connections (with the time its TCP connections take to open in the line below, while `tcp_latency` is on), state (online / offline).
- Sorted by address by default, with the arrow in the header of that column; clicking a column header changes the order. Search by name, MAC, address, interface or port. 25 devices per page.
- The host name is what the device says about itself (section 6.5); the page puts it into the DOM only as text (`textContent`) and never into HTML; when it is too long it is cut, with the full text on hover.
- Devices that are not in the device table (seen only in leases, reservations or the neighbour table, and not yet through egress NAT) have no counters; their rates, totals and connections show "—" too, and they sort after the devices with numbers.
- The default order: by the first address (IPv4 before IPv6, by number), so the rows keep their places while the rates change; offline devices have no address and come last, by MAC. The cards on a phone have that header among the ones above them. Clicking a header sorts by that column, clicking it again turns the order around, and the third click goes back to the default order, as does "Reset View". An earlier version sorted by the sum of the rates, which no header showed and which moved the rows at every refresh.

### 7.6 Changes to the API

- `GET /api/devices`: the list has `sampled_at_ms`; with `connections=1` it also has `connections_sampled_at_ms` and `connections` per device.
- The kernel runtime has one more read-only method: counting the connections in the flow table by device number. The TC engine implements it, the others do not.

### 7.7 Tests and acceptance (4b)

#### Acceptance on the test machine

Script `scripts/devices-box` (`run.sh rates`, about 10 minutes), test machine Debian 12 with kernel 6.12.117 and 4 cores, a release daemon with 4b. Topology: the LAN `br-lan` of lan_core (192.168.1.1/24, no DHCP, automatic egress NAT to wan0) with the member ports lan0, lan1 and lan2, behind each a netns with a device (c0, c1, c2, with fixed MACs, and IPv6 and the veth offloads off); behind wan0 a netns with a server. Each device first sends one UDP packet to the router so that it is in the neighbour table.

Result: all 8 checks pass, there is no panic in the daemon's log, and afterwards only lo and ens18 are left on the host.

Connections:

- All three start at 0. c0 opens 5 TCP connections and 3 UDP 5-tuples, c1 2 and 1, c2 none: `connections` is exactly 8, 3 and 0.
- While iperf3 runs the readings are 7, 5 and 4: 2 sessions per device, each with a control and a data connection, and c0 and c1 have 3 and 1 UDP 5-tuples that have not expired yet.
- After c0 has sent one UDP packet from each of 15000 source ports: c0 has 15003 (with the 3 that have not expired), the other two are unchanged.

Rates: iperf3 sends TCP at fixed rates for 75 seconds (c0 40 Mbit/s up and 15 down, c1 8 and 60, c2 3 and 5), without retransmissions. The page's endpoint is read every 5 seconds and the rate computed with `sampled_at_ms`. The reference is the counter of the veth on the router's side: its bytes minus 14 bytes of Ethernet header per frame, that is IPv4 bytes, as the device table counts (section 2.5).

- 12 windows of 5 seconds × 3 devices × 2 directions: the largest error is 0.68%, with a criterion of 2%. It comes from the difference in the time of sampling between two readings, which shows more the shorter the window.
- Totals over a minute: no device and direction differs from the line by more than 0.0006% (a few dozen bytes).

In the first run the error of the totals was inversely proportional to the rate: 0.38% for c2 at 3 Mbit/s up and 0.03% for c0 at 40 Mbit/s up, exactly one full-size packet missed per connection per second. This led to the two gaps described in section 2.5; the numbers above are from after the fix.

Additional CPU of the router while the page is open (the daemon and its child processes, utime plus stime, windows of 60 seconds, as a percentage of one core):

- With few connections: 0.050% idle, 0.066% with the page refreshing every 5 seconds without connection counts, and 0.083% with them. Having the page open takes about 0.03% more.
- With 15000 flows: a request with connection counts (with a new scan) takes 19.4 ms, and one without 1.4 ms. With one scan per 5 seconds for the page, scanning takes at most 0.4% of one core. The differences between three windows of 60 seconds (0.93% idle, 0.89% with connection counts, 0.98% without) are within the noise; the daemon's cost at that time is mostly the 15000 flows created at the beginning of each window.

#### Automated tests

- Test machine (Linux, root, in private netns):
  - 2025 unit tests of veer_app pass;
  - all 6 tests of root_device_table pass. Three are new: `root_device_table_counts_live_connections_by_terminal` (three connections count as `{number: 3}`), and `root_device_table_counts_every_packet_across_fast_path_windows_symmetric` and `_full_cone` (20 UDP packets 200 ms apart, across four fast path windows; exactly 20 packets each way, exactly 20 × 540 IPv4 bytes up, and at least 20 flow cache hits). The last two fail on a test binary with the object from before the fix: only 16 and 13 upload packets were counted;
  - the root groups that go through the TC path changed here: root_device_inventory 1, root_egress_nat 14, flow cache 13, root_policy_egress 3, hot_restart 22, root_plugin_lan 2, all pass.
- Verifier matrix (forward-tc-bpf.c was changed here): clang 14/18/21 × 6.12, 5.10.0-32, 5.15.0-25, 5.15.0-203 × traffic statistics on/off × device table on/off, all 48 load. The processed instructions of the worst programs are 0.1% to 1.9% more than in 3a; the tightest is 5.15.0-203 with clang 14 at 549k (the limit is 1 million).
- Windows: `riir_test --workspace` 2321 pass, 0 fail (2317 after 4a); clippy (`-D clippy::correctness`) passes. The fixed counts of `tc_object_folds_and_switches_like_go` in veer-ebpf changed with this fix to 417 folded reads of settings (61 for the device table) and 255 switchable clock calls, the same for the objects of clang 14, 18 and 21.
- Page: the 195 web and 65 plugin tests of `npm test` pass, and so do all 66 Playwright tests. The new test of the devices page checks, in a desktop zh-CN and a mobile en-US viewport: 2.0 and 3.0 MB/s computed from two samples; addresses folded into +2; connection counts 12 and 3; "—" for a device only in the leases; the numbers at the top; searching; sorting by connections; the note when the device table is off; opening `#devices` directly; a malicious host name appearing only as text; no horizontal overflow of the page.

Not run: the XDP engine (the device table is only on TC, section 3.5); the plugin gates (no plugin was changed).

## 8. Actions on the devices page (4c)

### 8.1 Goal

Three actions on the devices page of section 7: limiting, blocking and reserving an IP.

Criteria: a block takes effect within 1 second and existing connections are torn down (not just paused and continued once the block is lifted); new connections work at once after it is lifted; the buttons are disabled in read-only mode; a limit measures close to its setting (as in 2c: 9 to 10.5 Mbit/s with 10 Mbit/s set).

The scope is that of the device table (section 1): limits and blocks concern the Internet traffic of a device, IPv4 and IPv6. Traffic that comes in through port forwards, traffic to the router itself (DNS, the panel) and traffic to the rest of the LAN are not affected, and the confirmation for blocking on the page says so.

### 8.2 A block tears down existing connections

The block of 2c only set a flag: the dataplane dropped every packet of the device (including those that hit the flow cache), existing TCP connections stood still, and they went on when the block was lifted. "Block" on the page should cut the device off, so 4c adds one step in the host:

- When `PUT /api/devices/{device}/policy` changes `blocked` from false to true, the host evicts the device's connections by its MAC after writing `terminals`. This is the implementation of the plugins' `dataplane.flows.evict({"client_mac": ...})`: the MAC is turned into its current addresses with the neighbour table, and the connection entries of these addresses in the flow table (both banks) are deleted with the NAT mappings that belong to them alone.
- The eviction comes after the flag: the dataplane first starts to drop, then the entries are deleted; packets that arrive meanwhile are dropped too and do not create entries again.
- Writing a block while the device is already blocked, changing only the limits and lifting the block evict nothing.
- A failed eviction is only logged and does not make the request fail: the flag is in effect and the device is cut off all the same; only old connections could go on after the block is lifted.
- The response has `evicted`: the number of flow table entries deleted by this eviction, present only when there was one.

Later packets (not SYN) of a TCP connection whose entries were deleted cannot create a new entry and are dropped. Packets the server sends back find no reply entry and go to the router's own stack, which answers with a RST, so the connection closes on the server's side. Old connections therefore do not go on after the block is lifted, and the device's side times out or gets a RST the next time it sends; this is intended. UDP has no connection state: after the block is lifted, the next packet creates an entry as a new connection, possibly with another NAT port.

### 8.3 The page

- A last column, "Actions", in every row with the panel's existing action menu: "Rename" (section 10), "Limit", "Block" ("Unblock" when the device is blocked; red, like everything in the menus that deletes or cuts something off), "Clear policy" (only with a limit or a block) and "Reserve IP" (see 8.4). Menu labels are plain words without an ellipsis, on every page.
- Limit: two number fields in a dialog, upload and download, in Mbit/s, decimals allowed, empty or 0 for no limit, at most 10000 (the limit of the API is 10,000,000 kbit/s). When submitted, the values are multiplied by 1000 and rounded to kbit/s (`upload_kbps`, `download_kbps`), and the current block is sent along (the API replaces the policy as a whole). Errors from the API are shown in the dialog; when the dialog was closed before the answer, a notification names the device.
- Block: a confirmation first (stating the scope of 8.1), then `blocked: true` with the current limits. When it succeeds, a message says how many connections were evicted. Unblocking needs no confirmation and writes `blocked: false`, keeping the limits.
- Clear policy: `DELETE /api/devices/{mac}/policy`, without a confirmation.
- State column: besides online and offline, a device with a policy has one more mark: "Blocked" or "Limited ↑x ↓y" (in Mbit/s; a direction without a limit is left out).
- With the device table off the menu has no limit, block or clear policy (the API returns 409), only Rename and Reserve IP. With the device table on, every device has these items: limiting or blocking a device that is not in the table (one that appears only in leases or reservations) registers it by MAC.
- While an action is running the row's menu is disabled, and afterwards the list is fetched again.
- Read-only mode (`app.state.readOnly`): the menu button is disabled, with the hint "Read-only mode: changes are off". When the read-only state changes, the current page is drawn again at once. The API refuses writes anyway.

### 8.4 Reserving an IP

Reserving an IP creates a DHCPv4 reservation for the device on the LAN it is on. It is written to whoever hands out addresses on that LAN:

| LAN | How it is recognized | Where it is written |
|---|---|---|
| A managed network of the core | enabled in `GET /api/managed-networks`, with IPv4 on | `POST /api/managed-network-reservations` (`managed_network_id`, `mac_address`, `ipv4_address`, `remark`) |
| A LAN managed by a plugin (lan_core from 1.7.0 on) | a running plugin whose `lan.adapter` service lists the action `set_reservation` and the resource `dhcpv4_plans`; in the enabled records of that resource, `data.bridge` is the bridge and the key of the record is the LAN | the plugin action `set_reservation` (`lan_id`, `mac_address`, `ipv4_address`, `remark`) |

- The menu has this item only when the interface of the device's lease (`lease.interface`) or the one it is on (`interface`) is one of these bridges. The page reads both places when it loads the device list and keeps the result for 60 seconds; when one of them cannot be read, the other still works and it is read again next time. An older lan_core has no `set_reservation` in its service, so its LANs do not have the item.
- The address is that of the lease, or the first IPv4 address when there is no lease; the remark is the host name. The confirmation says which address is reserved for which device on which managed network or LAN, and the reservation is created after it. To change the address, go to "Fixed IPs" on the managed networks page or the LAN page.
- Devices that already have a reservation (`reservation` has a value) do not have the item. The reservations in the list come from the host's DHCPv4 configuration, which has both kinds of LAN.

#### The lan_core side (1.7.0)

- Reservations are in a resource of their own, `reservations`, with one record per LAN: `{"lan_id", "items": [{"mac_address", "ipv4_address", "remark"}]}`. They are not in `profiles`: saving the LAN page replaces `profiles` as a whole, while the devices page can add reservations at any time, and two sides writing the same record would overwrite each other.
- Only the actions `set_reservation` (adds or replaces by MAC) and `delete_reservation` write it; the panel and other plugins cannot change the resource directly. The actions check that the MAC is a unicast address; that the IPv4 address is in the LAN's subnet and is not the network address, the broadcast address or the router's own; that no other device has it; that the remark has at most 64 characters; and that a LAN has at most 200 reservations. They are refused in read-only mode.
- Both actions change and apply only the `dhcpv4_plans` record of this LAN; they do not touch bridges, addresses, NAT or IPv6, and other devices' leases are not affected. When the host refuses the new plan, the stored reservations are put back as they were and the action reports the error.
- The address may be outside the pool. The device gets the new address at its next renewal or when it reconnects (the server answers a renewal of the old address with a NAK).
- Reservations that no longer fit after the LAN's subnet was changed stay in `reservations` and are not written into the plan: the host refuses a whole plan for one that does not fit, and the LAN would be without DHCP. The LAN page marks them as outside the subnet; they work again when the subnet is changed back.
- Without reservations the plan has no `reservations` field, as written by 1.6, so an upgrade does not rewrite the plan. `status.dhcpv4_plan` has no reservations (they change without applying the network).

### 8.5 Changes to the API

- `PUT /api/devices/{device}/policy`: when `blocked` changes from false to true, the device's connections are evicted and the response has `evicted`.
- The rest is unchanged: reserving an IP uses the existing reservation endpoint or the LAN plugin's action (8.4), and the host has no new endpoint.

### 8.6 Tests and acceptance (4c)

#### Acceptance on the test machine

Script `scripts/devices-box/block.sh` (`run.sh block`, about 2 minutes), test machine Debian 12 with kernel 6.12.117 and 4 cores, a release daemon with 4c. The topology is that of 7.7 with only two devices, c0 (the one acted on) and c1 (for comparison), the `br-lan` of lan_core with automatic egress NAT to wan0, and a netns with a server behind it. The server sends a line with a counter every 20 ms on each TCP connection and echoes UDP; c0 and c1 each open a TCP connection and receive the counter, and c0 also sends a UDP packet every 20 ms. All times are from the clock of the same machine.

Result: all 23 checks pass (run twice, the second time after fixing a background process the script had failed to end), there is no panic in the daemon's log, and afterwards only lo and ens18 are left on the host.

| Item | Result |
|---|---|
| The block request | `PUT` takes 16 ms, `evicted` is 4 (one TCP connection and one UDP 5-tuple, each with a forward and a reply entry) |
| The block takes effect | the last TCP counter and the last UDP echo c0 received are both within 0.011 seconds of sending the request (criterion 1 second); none at all in the following 4 seconds |
| Existing connections are torn down | the connection on the server's side is closed by a RST 0.045 and 0.231 seconds (two runs) after the request was sent: the retransmitted packet finds no reply entry, and the router itself answers with a RST |
| While blocked | c0 cannot open new connections; c0 has no entries in the flow table (0 connections); c1 goes on receiving the counter |
| Unblocking | the response has no `evicted`; a new connection of c0 gets its first counter after 4 ms; UDP echoes are back at once; the old connection never receives a counter again |
| A limit of 10 Mbit/s (set through the API, both directions) | iperf3 throughput at the receiver without the first 2 seconds: 9548 and 9543 kbit/s up, 9551 and 9542 kbit/s down (criterion 9 to 10.5); above 50 Mbit/s up after clearing |

For comparison, the block of 2c only set the flag (section 5): the TCP transfer stood still, and the same connection went on when the block was lifted. Since 4c old connections do not go on, as section 8.2 intends.

The throughput under a limit is TCP payload: the limit counts IP bytes, a packet with 1448 bytes of payload has 1500 IP bytes, so 10 Mbit/s of IP traffic is about 9.65 Mbit/s of payload, and the measurements are slightly below that.

The first run showed a problem of the script itself: the two background clients of c0 were started through `sh -c`, only the outer shell was ended, and two python processes were left holding the lock of the netns wrapper script, which blocked the next root tests. The script now starts `ip netns exec` directly (which execs into python) and ends the processes by their own PIDs; after the second run no processes were left.

#### Automated tests

- Unit tests: `a_policy_write_says_when_it_blocked_a_device` (only a change from not blocked to blocked is reported, also for a newly registered device; writing a block again, changing only the limits and lifting the block are not; the limits are kept with a block); `a_block_evicts_the_flows_of_the_device_once` (through the HTTP API: a block evicts once, and `evicted` is the number of entries evicted; a second block, a changed limit, lifting and clearing evict nothing. Resolving addresses by MAC exists only on Linux; on other platforms the block still succeeds, without `evicted`).
- Test machine (Linux, root, in private netns): 2026 unit tests of veer_app pass, with `a_block_evicts_the_flows_of_the_device_once` on its Linux branch; root_device_table 6, root_device_inventory 1 and root_policy_egress 3 (with `root_policy_egress_targets_select_exits_fail_closed_and_evict`, which evicts flows by condition) all pass. In that unit run 1 item of the API corpus did not match, because the test binary was built before the corpus entry for `auth.js` was updated; it passes on Windows after the update.
- Windows: 1531 unit tests of veer-app pass, 0 fail; the API corpus (992 items) passes; clippy (`-D clippy::correctness`) passes.
- Page: the 198 web and 65 plugin tests of `npm test` pass. New unit tests of the page check the conversion and range of Mbit/s and kbit/s, which actions a row has (device table on or off, with and without a policy, managed networks of the core, disabled ones and ones with only IPv6, the bridges of lan_core, an existing reservation, no IPv4 address), and the state marks. All 68 Playwright tests pass. The new tests go through this on desktop zh-CN and mobile en-US: the menu items; the limit dialog (invalid input stays in the field, the error disappears when it is changed, Enter submits, kbit/s is what is sent, Esc closes without writing); the block confirmation says that IPv6 is not affected, the request keeps the limits, a message gives the number of evicted entries, and the state shows as blocked; unblocking keeps the limits; clearing the policy; reserving an IP with the leased address and the managed network; in read-only mode the menu of every row is disabled with a hint, and works again when the mode is off. The page has no horizontal overflow.

Not run: the verifier matrix and the root groups of the dataplane (4c did not change the BPF C code); the plugin gates (no plugin was changed). Reserving an IP on a LAN of lan_core was added later, see 8.7.

### 8.7 Tests and acceptance (fixed IPs of lan_core)

Script `scripts/devices-box/reserve.sh` (`run.sh reserve`, about 40 seconds), test machine Debian 12 with kernel 6.12.117, the real daemon and lan_core 1.7.0, two client netns on a member port each, leasing real addresses with a DHCP client. 2026-12-18: all 35 checks pass.

| Item | Result |
|---|---|
| Reserving the current address | a renewal gets the same address; `GET /api/devices` has the reserved address and the remark |
| Changing to an address outside the pool | there is still one entry in the plan; renewing the old address gets a NAK, and a new lease has the reserved address; the other device renews as usual; bridge and member ports do not change |
| Refusals | an address another device has, one outside the subnet, the router's own address, a multicast MAC, a LAN that does not exist: each with its reason, and existing reservations do not change |
| Applying again, changing the subnet | the reservation is still there after applying again; after changing to 10.8.0.0/24 it is not in the plan, the device leases an address from the new pool, and it is still stored in `reservations`; after changing back it works again |
| Restarting the daemon | the reserved address is leased and is still in the list |
| Deleting | the plan has no `reservations` field, the list has no reservation, and the device leases an address from the pool; deleting once more is not an error |

Automated tests: unit tests of lan_core (the checks of the actions, replacing by MAC, the plan and rolling it back, reservations that do not fit the subnet, read-only mode, an unchanged plan without reservations); `devices.test.js` (how both kinds of LAN are recognized, an older lan_core does not have the item); Playwright goes through reserving an IP on the devices page and adding, changing and deleting on the "Fixed IPs" card of the LAN page, on desktop zh-CN and mobile en-US.

## 9. Deleting the records of offline devices

### 9.1 Goal

With the device table on, every MAC that appeared in the neighbour table is registered in it and stored in the database (sections 3.2 and 3.3), and going offline does not delete it. Phones with random MACs and visitors that came once stay in the list until the 4095 numbers have run out and reclaiming begins. This section adds three things to the devices page and the API:

- Deleting the record of one device.
- Cleaning up all offline devices that can be deleted at once.
- Cleaning up devices automatically that have been offline for more than N days, 30 by default, which can be changed or turned off.

All three delete the same thing by the same rules.

**A device can be deleted** when all of these hold:

1. It has a record: `table` is one of its sources (with the device table on, it is in the device table; with it off, in the `devices` table of the database). Devices that appear only in the neighbour table, leases or reservations have no record to delete.
2. It is offline: `online` is false, and no neighbour table of a LAN interface has it.
3. It has no policy: no limit and no block. A policy was set by the user and must not go along with something else; clear it first.
4. It has no fixed IP: no DHCPv4 reservation. The user made the reservation for this machine, so its record (totals, first time seen) should stay too.

**What is deleted**: the row in the `devices` table of the database (policy, totals, first and last time seen, number). With the device table on, the device is also removed from memory and the eBPF maps are cleared as when reclaiming (section 3.2): first `terminal_ids[MAC]` is deleted, then `terminals[number]` and `terminal_stats[number]` are cleared, and the number goes to the end of the free queue. A number just deleted is therefore reused only after 16 more registrations, as with reclaiming.

**Afterwards**:

- When the machine comes online again, the neighbour event registers it as usual, with another number, counters from 0 and this time as the first time seen.
- Its DHCPv4 lease is not touched. Until the lease expires the device still appears in the list (with `lease` as the only source), without a record and so without a way to delete it again; it disappears from the list when the lease expires. The confirmation says so.
- Nothing else is affected: leases, reservations, neighbour tables, connections and rules are not touched.

The order is: first the row in the database, then memory and the maps. When deleting from the database fails, the request fails and memory and maps are not touched. The deletion holds the lock of the device table and checks the policy once more: when someone set a policy just between the check and the deletion, the device stays (deleting a single one returns 409). When the device happens to come online after the check, its record is deleted all the same, and the next neighbour event registers it again.

### 9.2 Deleting the record of one device

`DELETE /api/devices/{mac}`

`{mac}` accepts only a MAC address (in the formats of `/api/devices/{device}/policy`). IP addresses are not accepted: an offline device has no address on the LAN, so the neighbour table cannot resolve it.

On success it returns 200:

```json
{ "removed": ["aa:bb:cc:dd:ee:ff"], "count": 1 }
```

| Status | Case |
|---|---|
| 400 | The MAC is malformed or not a unicast address, or an IP address was given |
| 404 | There is no record of this device (it is not in the list, or comes only from the neighbour table, a lease or a reservation) |
| 409 | The device is online; has a limit or a block (clear the policy first); has a fixed IP (delete the reservation first). Checked in this order, and the error says which |
| 423 | Read-only mode |

`/api/devices/{mac}` has only `DELETE`; other methods return 405. It works with the device table off too and then deletes the row in the database.

### 9.3 Cleaning up offline devices

`POST /api/devices/cleanup`

The body can be left out, or be:

```json
{ "offline_days": 7 }
```

Deletes all devices that can be deleted (9.1); with `offline_days` (1 to 3650), only those last seen more than that many days ago. 0 or leaving it out means that the time does not matter. "Last seen" is `last_seen`, or `first_seen` when there is none, and a device with neither counts as a long time ago.

It returns 200 and the deleted devices: `{"removed": [...], "count": n}`, with `count` 0 when there was nothing to delete. An `offline_days` that is not an integer from 0 to 3650 or a body that is not a JSON object returns 400, and read-only mode 423.

The list (9.5) computes `cleanup.removable` with the same conditions, so the number in the page's confirmation is the number that will be deleted, unless a device goes online or offline or changes its policy between the two requests.

### 9.4 Automatic cleanup

The daemon checks every hour: the records of devices offline for more than N days are deleted by the rules of 9.3 (like `POST /api/devices/cleanup` with `offline_days: N`), with a line in the log when something was deleted.

- N is 30 by default, 0 turns it off, and the maximum is 3650. The setting is stored in a new table `device_settings` of the core database (`name` as the primary key, `value` an integer) under the name `auto_cleanup_days`. Without that row the default is used, so upgraded installations have it on with 30 days. When the setting cannot be read, the default is used this time without caching it, and it is read again next time.
- The first time is 10 minutes after the daemon starts, then once an hour. There is no separate timer: it hangs on the host's monitoring loop (which runs at least every 20 seconds anyway), and the round in which it is due does it along the way, so there are no more idle wakeups and the actual interval is an hour plus at most 20 seconds. The wait of 10 minutes after the start lets the neighbour and device tables settle after a hot update or restart, so that devices that have not had time to appear in the neighbour table again are not taken for offline.
- As with the list, the kernel first confirms neighbours on the LAN interfaces that are out of date (STALE) (section 6.4, at most once in 30 seconds per process), so a device that has left counts as offline this time.
- It also runs with the device table off and then deletes devices stored in the database.
- Read-only mode does not affect it: that mode only blocks writes through the API, and this is maintenance the daemon does by itself, following a setting the user made earlier. Set N to 0 to stop it.
- The time offline is measured with the wall clock (`last_seen` is Unix time). Setting the system clock back does not delete too much; a big jump forward (a machine without an RTC that sets its clock only after booting, for example) makes devices look offline for a long time. The default of 30 days is much larger than such jumps, and before the first synchronization the daemon has just started and waits for 10 minutes anyway.

### 9.5 The settings endpoint, list fields and the page

**The settings endpoint**

- `GET /api/devices/settings`: `{"auto_cleanup_days": 30}`.
- `PUT /api/devices/settings`: the body is `{"auto_cleanup_days": 7}`, with the field required, an integer from 0 to 3650, and 0 for off. Returns the stored value. Read-only mode returns 423.

**New fields of `GET /api/devices`**

- Each device object has `removable`: whether it can be deleted by 9.1.
- The list has one more object:

```json
"cleanup": { "auto_cleanup_days": 30, "removable": 12 }
```

`auto_cleanup_days` is the current setting and `removable` the number of devices that can be deleted now. `devices.list` of plugins returns the same object with both fields; plugins can neither delete device records nor change the setting (there is no host method for it).

**The page**

- The last item of a row's action menu is "Delete", only in rows where `removable` is true, in red like the delete items of the other pages' menus. It asks first: the confirmation says that the record of this device is deleted (its totals and the first and last time seen), and that the device appears again and counts from zero when it comes back online; when it has a lease, a sentence says that it stays in the list until the DHCP lease expires. After the confirmation comes `DELETE /api/devices/{mac}`, a message that the record of the device was deleted, and the list is fetched again. The menu is folded into the dropdown, so the height of the rows and the columns do not change.
- To the right of the page title (where the managed networks page has its runtime tools) there are two things:
  - "Auto clean-up" with a dropdown: off, 7, 14, 30, 60, 90, 180 and 365 days; when the current value is none of these (another number of days was set through the API), it is added. A change sends `PUT /api/devices/settings` at once, with a message about the new setting; when it fails, the error is shown and the old value comes back. It is not shown when the list has no `cleanup` yet (an old daemon).
  - The "Clean Up Offline" button: hidden when `cleanup.removable` is 0. It asks first: the confirmation says how many will be deleted (that is `removable`), which ones are kept, and how many of them have a lease and stay in the list until it expires. After the confirmation comes `POST /api/devices/cleanup` (without `offline_days`), a message with the number deleted, and the list is fetched again.
  - Both have the same height, border and corners as the other buttons in the title area, without an additional note. The hint on hovering over the dropdown explains the rules of the automatic cleanup.
- Read-only mode: the menu is disabled anyway (section 8.3); the dropdown and the button are disabled, with the hint "Read-only mode: changes are off".

### 9.6 Tests

- Unit tests (veer-app):
  - `a_record_is_removable_only_offline_without_a_policy_or_a_reservation`: `removable` and the reason for a refusal in the order of 9.1 (404 without a record; 409 when online, with a policy or with a reservation); when several do not hold, the first one is reported (online and blocked is reported as online).
  - `remove_takes_the_record_out_of_the_maps_and_the_store`: after deleting it is gone from `terminal_ids`, `terminals`, `terminal_stats` and the database, and the number is at the end of the free queue; a device with a policy stays.
  - `a_record_is_deleted_only_offline_without_a_policy_or_a_reservation` (through the HTTP API; the test has no LAN interfaces, so all devices are offline): 409 with a policy or a reservation, 404 for one with only a lease, 400 for an IP address and a multicast MAC, 405 for `GET /api/devices/{mac}`; an upper-case MAC separated by `-` can be deleted too, after which it is gone from the database, the device table and the list, `cleanup.removable` changes accordingly, and deleting again returns 404. That `PUT /api/devices/{mac}` returns 405 is in `bad_requests_are_refused`.
  - `cleanup_removes_offline_records_by_age`: with the device table on and off; `offline_days` deletes only those old enough, and without it all are deleted; those with a policy stay; an invalid number of days and a body that is not an object return 400, and `GET /api/devices/cleanup` returns 405.
  - `the_cleanup_setting_is_stored_and_checked`: 30 by default; out of range, decimals, booleans and a missing field return 400; after saving, `cleanup` of the list changes accordingly and a new process reads the same value from the database; 0 is stored as 0.
  - `the_monitor_cleans_old_records_hourly_after_a_delay`: no cleanup within 10 minutes of the start; when due, devices offline for more than 30 days are cleaned up and those with a policy stay; with 0 nothing is done that time; after changing to 1 day nothing is done within the hour, and the next time the new setting applies.
  - The list of refusals in read-only mode now has `DELETE /api/devices/{mac}`, `POST /api/devices/cleanup` and `PUT /api/devices/settings`; `GET /api/devices/settings` works as usual.
  - veer-store: reading and writing `device_settings`, and `delete_devices`.
- Unit tests of the page: which rows have "Delete" (only `removable === true` counts), and the options of the automatic cleanup dropdown (the fixed numbers of days, another number set through the API, invalid values).
- Playwright (desktop zh-CN, mobile en-US): "Delete" is in the menu only in rows that can be deleted, at the end and in red; cancelling writes nothing; deleting sends `DELETE` and shows a message, and the height of the other rows does not change; the confirmation for a device with a lease has the sentence about it; the confirmation of "Clean Up Offline" has the number and how many have a lease, sends `POST`, and afterwards the button is gone and the dropdown still there; the dropdown and the button have the same height and corners, and changing the setting sends `PUT` (7 days, off); in read-only mode both are disabled with a hint and readable in the light and the dark theme; other pages do not show the two; the page has no horizontal overflow.

## 10. Names of devices

### 10.1 Goal

The list takes a device's name from the host name in its DHCPv4 request or from the remark of its reservation. A device with a static IP set on the device itself has neither and was listed as "Unnamed". Any device on the list can therefore be given a name on the page.

- The name belongs to the MAC address. It stays when the IP address changes, and with the device table off. A phone that changes its random MAC address is a new device without a name.
- It is only for display: `hostname` keeps what the device said, and local names in DNS still come from the leases.
- It is stored apart from the record (the table `device_names`: `mac`, `name`). Deleting the record of a device (section 9) keeps the name, which is back when the device is. Backups have it.
- The daemon does not look for names on the LAN by itself (mDNS, NetBIOS, LLMNR). That needs a listener that runs while nobody looks at the page, reaches only devices on the same link, and anyone on the LAN can answer with any name.

### 10.2 The API

- `PUT /api/devices/{mac}/name` with `{"name": "NAS"}`: at most 64 characters, without control characters; spaces around it are removed, and an empty name takes the given one back. It returns the object of the device. Only a MAC address is accepted; a device that is not on the list returns 404. Read-only mode returns 423.
- Each device object of `GET /api/devices` and `devices.list` has `name`, an empty string when none was given. Plugins cannot set it.

### 10.3 The page

- "Rename" is the first item of every row's action menu. The dialog shows the MAC and the address, the name given so far, and as a placeholder the name the list would use without it.
- The first column shows the given name; the host name is in the hint on hovering over it. Search finds both, and sorting by device, confirmations and messages use the name shown.

### 10.4 Tests

- veer-store: reading, writing and removing names; both stores give the same answers.
- API: with the table on and off; a device with only a lease or a reservation; a name survives deleting the record; length, control characters, IP address, unknown device, read-only mode.
- Page (unit and Playwright, desktop zh-CN and mobile en-US): the order of the names, search, the dialog with the keyboard, an error from the API, taking a name back.
