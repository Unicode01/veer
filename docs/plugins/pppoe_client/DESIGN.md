# pppoe_client: Wake-ups While a Session Is Idle

English | [简体中文](DESIGN.zh-CN.md)

How many times per second the main Veer process and the plugin workers are woken together while a PPPoE session is up without traffic. This is the design and acceptance record of item 7 of the roadmap.

## Goals

- In a 60-second window after the session has settled, the daemon and worker processes together have at most 1.0 wake-ups/s.
- The time to detect a lost peer does not change: still `keepalive_interval_ms × keepalive_failure_threshold` plus one confirmation (`keepalive_confirm_timeout_ms`).
- The 5 PPPoE black-box variants of the privileged gate pass (plain, flowcache, ipv6, timerfence, autoredial), and the limits on disk writes and CPU of the steady variant (`VEER_PPPOE_BLACKBOX_STEADY_SECONDS`) do not change.

## Baseline

Test machine (6.12, 4 vCPUs), release daemon of dev d53deaa, idle after the PPPoE black box has set up a session, keepalive 10 seconds (the default), two samples of 60 seconds: 4.07 and 4.02 wake-ups/s. By thread:

| Thread | Per second | Source |
|---|---|---|
| `plugin-vm-pppoe` (daemon) | 1.70 | About 8 calls across processes per keepalive, each of which wakes it once |
| `veer-plugin-N` (delivery thread of the worker) | 1.62 | The other end of the same calls |
| `veer-monitor` (daemon) | 0.50 | A fixed round of checks every 2 seconds |
| `plugin-timers` (daemon) | 0.20 | Every keepalive sets its timer again, which wakes the timer thread |

This count only covers threads that exist at both ends of the window; the `plugin-timer` thread started whenever a host timer is due is not in it, and the new measurement adds it by counting `sched_switch` with perf.

The calls across processes of every keepalive (`service_lcp_echo_timer`): the session record is read twice (to confirm that the timer still belongs to the current session), the profile and the password are read, the L2 identity record is read, two maps are read twice each (the peer activity counters before and after the echo), the redial timer is cleared and the keepalive timer set again; the LCP echo itself and `net.link.get` are already done by the worker in its process.

## Design

### 1. Worker timers (`timer.local.*`)

The worker keeps time on the delivery thread of the plugin instance and, when a timer is due, calls the plugin's `onLocalTimer` directly in the worker, without going through the host. This is the original design of section 5.5 of [PLUGIN_NATIVE_DESIGN.md](../../PLUGIN_NATIVE_DESIGN.md); time is kept with the timeout of `poll`, without a timerfd.

- Methods: `timer.local.setInterval(name, delayMs, payload)`, `timer.local.setTimeout(name, delayMs, payload)`, `timer.local.clear(name)` and `timer.local.list()`, all executed by the worker (listed in `worker_methods` of the contract) and effective at once.
- Delivery: the handler is `onLocalTimer`, the message type `TIMER`, the context `ctx.timer = {name, kind, delay_ms, payload, fired_at, local: true}`. When the delivery thread is idle, it waits for the instance socket with `poll`, with the due time of the next timer as the timeout; host messages and local timers run one after another, and the plugin is never called concurrently. After each timer a waiting host message is handled first, before the next one that is due; an interval that is due again when its own handler ends starts over from there.
- Inside `onLocalTimer` only methods that the worker itself executes (`net.link.*`, `net.l2.*`, `net.udp.*`, `crypto.*`, `timer.local.*`, reading maps with an open handle) and `log` and `post` can be called; calls of other host methods fail at once. Work that needs the host is delivered as a wake message with `host.post` and done in `onWake`.
- The deadline is 5 seconds and bounds L2/UDP waits. When the handler fails, the worker writes the error into the plugin log and the timer goes on; when it returns `Unhandled`, the timer is cleared with a warning.
- Timers are only in the memory of the instance: they are not part of the handler's timer transaction, do not appear in `timer.list` or in the host's view of timers, and are gone after the instance is unloaded or upgraded or the worker exits. The plugin sets them again in host handlers such as `onReconcile`. At most 32 per instance, with intervals of 10 ms to 24 hours.
- The host's runtime feature `control.worker_timers.v1` says that they are available; on hosts without it the plugin goes on using host timers.

### 2. Map handles (`ebpf.mapOpen`)

`ebpf.mapOpen(objectId, mapName)` is a host method with the same permission and checks as `ebpf.mapGet` (`ebpf.map_read`, an object declared by this plugin and loaded, a map that is not reserved). The host duplicates the FD of the map and gives it to the worker with the result of the call (the `CALL_REPLY` frame on the instance socket) through `SCM_RIGHTS`, without a new type of frame; a failed call carries no FD. It returns the type of the map, the key and value sizes, the number of entries and whether it is per-CPU. The worker records the FD in the instance by the return value, and opening the same map again replaces the old FD; all are closed when the instance is unloaded, with at most 16 per instance. Only calls of a native worker can carry an FD; calls from elsewhere are refused.

Inside `onLocalTimer`, `ebpf.mapGet` and `ebpf.mapGetPerCPU` on an open handle are read by the worker directly with `bpf(BPF_MAP_LOOKUP_ELEM)`, with the same arguments, result format and error texts as the host; in host handlers the two methods still go through the host and always read the map the host holds at that time. A handle stays on the map as it was when opened: after the object is replaced (an upgrade, a migration, the kernel module appearing or disappearing) the plugin should open it again. In practice all these cases also replace the instance; pppoe_client also opens them again when it first sets the keepalive after every `onReconcile`. The only consequence of an outdated handle is reading counters that no longer change, so that the keepalive goes back to sending an echo in every interval.

The worker therefore holds map FDs for reading; native plugins have no sandbox inside the process (see "Processes and fault boundaries" in PLUGIN.md), so giving an FD to the worker does not change the trust boundary.

### 3. The steady keepalive of pppoe_client stays in the worker

The host path (session set up, redial, `onReconcile`, the host timer `lcp_echo` due) does a complete keepalive as before: confirm the session, read the profile, prepare the L2 identity, send the echo, count the result and write records. At its end (when the host has `control.worker_timers.v1`; otherwise it goes on with the host timer) it opens the handles of the two counter maps (once per instance, and again after `onReconcile`), sets this round's timer payload (the effective profile, the session identity, the failure count, the peer activity counters, the note of the record) as the worker timer `lcp_echo`, and clears the host timer of the same name (left over from an upgrade of an older version).

The worker timer is due once per interval, and `onLocalTimer` only does this:

1. check with `net.link.get` that the exit interface is still there, its MAC has not changed and, with a custom MAC, promiscuous mode is still on;
2. with `keepalive_adaptive`, read the peer activity counters from the two handles (the received packets of `pppoe_traffic_stats` and the control frames of `pppoe_session_events`); when they differ from the last time, the peer counts as alive and no echo is sent;
3. otherwise send one LCP echo with the stored profile and wait for the reply (`net.l2.exchange`, executed in the worker).

When the result is good, there were no failures in a row before and the health record is not yet due for a refresh (60 seconds), that is all, and only the payload of the worker timer is set again with the new activity counters. In all other cases (the echo timed out or failed, the interface check did not pass, it has just recovered from a failure, a record has to be written) the result is given to the host path with `host.post`: `onWake` uses this result instead of sending an echo itself, and everything else is exactly the same as with the keepalive of the host timer: failure count, grace, confirmation echo, automatic redial, writing records, setting the timer again.

The rhythm of detecting a lost peer therefore does not change: one echo per interval, with failures counted on the host path from the first one on; the N-th failure is confirmed and followed by a redial, as before. A host timer sets the next one at the end of the echo; when a tick given to the host has to queue in the instance (within `post_session_control_ms` after the session is set up, control frames are processed in slices of up to 500 ms, and `onWake` may wait behind a slice), the next tick would be late by that time. So the worker includes the time of handing over (`posted_ms`), and the host subtracts the queueing time when it sets the worker timer again (below 20 ms it does not count, and at most half an interval is subtracted); the next steady tick in the worker goes back to the full interval. All paths on which a session is replaced (redial, disconnect, disable) already cleared the `lcp_echo` timer and now clear the worker timer too. When a result given to the host belongs to a session that is no longer the current one, the host writes nothing and clears a worker timer that still carries this payload. The tunnel check every 5 minutes also verifies: when the current session is up but has no worker timer (and no host timer), it sets a host timer of 250 ms to start again from the host path.

### 4. The monitor sleeps until something is due

`veer-monitor` no longer runs a fixed round every 2 seconds but computes the next check that is due and sleeps until then or until it is woken:

- Items with a due time use their own intervals: kernel maintenance 10 seconds, the attachment check 15 seconds, the rebuild check after a degradation 30 seconds, the retry of kernel fallbacks 30 seconds, kernel statistics every 5 seconds only within the 15-second window in which somebody is looking, the drift check of managed networks (5 minutes when the netlink subscription works and nothing has changed, otherwise 10 seconds), the safety scan of the plugin directory 5 minutes, the observation of plugin packages (5 seconds with a package under observation, 5 minutes when idle), and the retries of plugin reconciles and the re-check of the network inventory at the times arranged for them.
- A round every 2 seconds remains in these cases: there are userspace forwarding workers or a shared proxy, there is a worker being drained, table pressure is in effect or has a level, or the plugin directory has no working inotify watch or a scan is in progress.
- Wake-ups (`MonitorWake`): inotify reports a change in the plugin directory, the inputs of managed networks change (interface addresses, writes and actions on plugin resources, the end of a plugin reconcile), a dataplane reconcile ends (userspace workers and kernel fallbacks change there), a re-check of the network inventory is arranged, somebody begins to look at kernel statistics, the netlink monitor loses its subscription, or at shutdown. A wake-up brings the next round forward, but two rounds are still at least 2 seconds apart.
- Upper limit: it sleeps at most 20 seconds, the idle interval of the table pressure sampler (the pressure sample is refreshed in every round).

## Method of measurement

Temporary scripts outside `scripts` were in the session's scratchpad (`p7/`): `plugins/pppoe_client/test-blackbox-linux.sh` runs inside the netns_wrap wrapper, keeps the session for 110 seconds after it is set up and is sampled for 60 seconds from the 30th second on; `wakeups_tree.py` counts context switches by thread, and perf `sched_switch` counts all Veer threads (including those started and ended within the window). The detection time of a lost peer is the item `drop_server_session` of the autoredial variant (milliseconds from cutting off the AC until a new session is usable), with the baseline and the new version run alternately, three times each.

## Acceptance results

Test machine (6.12, 4 vCPUs, 2026-12-14). base is the release daemon of dev d53deaa with pppoe_client 1.12.3, new is the daemon of this change with pppoe_client 1.13.0; the two trees ran alternately.

**Idle wake-ups** (idle after the session is set up, keepalive 10 seconds, adaptive, a 60-second window from the 30th second on):

| | base | new |
|---|---|---|
| daemon + worker, threads present at both ends of the window (per second) | 4.02, 3.92, 4.07 | 0.60, 0.58, 0.58, 0.60 |
| Including threads started and ended within the window (perf `sched_switch`, per second) | 4.17 | 0.58, 0.60 |
| CPU | 0.067–0.083% | 0.017–0.050% |

new by thread: `veer-monitor` 0.25–0.27, the worker's delivery thread 0.18 (one keepalive tick every 10 seconds, plus handing a record to the host every 60 seconds), `plugin-vm-pppoe` 0.10–0.12 (writing that record), the rest 0.03. The `plugin-timer` thread that base starts whenever a host timer is due (0.10 per second) no longer appears.

**Detecting a lost peer** (the autoredial variant: keepalive 3 seconds, 3 failures, confirmation 1 second; from cutting off until a new session is usable, in milliseconds, base/new alternately, 3 rounds each):

| Case | base | new |
|---|---|---|
| The AC sends a Terminate-Request (the session_end ring) | 1686–1948 | 1665–1686 |
| The AC disappears silently (`drop_server_session`) | 11997–12019 | 11789–12070 |
| Another AC (`replace_access_concentrator`) | 11859–11921 | 11818–11923 |

The first version of the implementation was 0.3–0.8 seconds slower in the two silent cases. A capture on the WAN showed: between failed echoes both sides have 4.006 seconds (interval 3 seconds + waiting for the echo 1 second), and only after the first failure new had 4.51 seconds. A log with timings showed that the extra 0.5 seconds lay between the worker handing over (`host.post`) and the start of `onWake`: `post_session_control_ms` of the black box is 5000, control frames are processed in slices of 500 ms within 5 seconds after the session is set up, and the test cuts off exactly when the new session has just been confirmed usable. With the compensation for queueing (section 3 of the design) it is the same as base. Both sides occasionally have a long tail of 14.6–17.7 seconds (3 times for base and 2 times for new in these runs), which the test had before and which has nothing to do with this change.

**Gate**: the 5 PPPoE black-box variants (plain, flowcache, ipv6, timerfence, autoredial) ran twice on new, and all passed; in the steady variant (keepalive 2 seconds, 60 seconds) the CPU was 1.02% for base and 0.92% for new, both with 1 record write, without network transactions or password writes.

**Tests**: on Windows all unit tests of veer-app pass (the digests of two Go comparison fixtures were updated with the contract going to v27), and 78 of pppoe_client; on the test machine 2044 unit tests of veer-app, 44 of the worker crate, 61 native plugin tests with a real worker and the echo plugin (with a new end-to-end test of worker timers: `onLocalTimer` runs in the worker, host methods are refused, `host.post` reaches `onWake`), and all root tests, 244/244.

**Limits**:

- Worker timers are not in the handler's timer journal or in `timer.list` and are not handed over in an upgrade; pppoe_client sets them again after `onReconcile` and in the tunnel check (5 minutes).
- A map handle refers to the map as it was when opened; pppoe_client opens it again after every `onReconcile`. The only consequence of an outdated one is that the keepalive goes back to sending an echo in every interval.
- `onLocalTimer` in the worker and host messages run one after another, so a local handler can delay host messages by at most 5 seconds.
- `ebpf.mapOpen` can be called only in handlers delivered by the host (at run time).
- A healthy session still hands one record to the host every 60 seconds.
- The monitor sleeps at most 20 seconds and is brought forward by wake-ups; with userspace forwarding workers, table pressure or no working watch on the plugin directory it still runs a round every 2 seconds.
