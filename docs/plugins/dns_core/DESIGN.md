# Design of the DNS Core Plugin

English | [简体中文](DESIGN.zh-CN.md)

Status: lab. Phase 1a (forwarding, cache, hosts, status page) is accepted; for 1b (blocking and steering to upstreams) see section 10; for 1c (handing out this router in lan_core with one click) see section 11; for 1d (DoT/DoH upstreams, query log) see chapter 15; for rule sets for clients and names that follow the VPN exit see chapter 16.

## 1. Goals

A DNS service for the LAN, on the router:

- A local cache: repeated queries do not go to the upstream again.
- Custom hosts: local names are answered directly and do not leak to the upstream.
- Blocking of names, and upstreams chosen by name (1b).
- lan_core points the DNS that the LAN hands out at this router with one click (1c).

Constraints:

- No cost for those who do not use it; when it is enabled and idle, there are no wake-ups by timers.
- Queries do not pass through the host process: neither a reload of the host nor a blocked plugin affects the latency of resolving.
- A crash affects only DNS, not dialling and not the WAN plugins.
- It does not listen on the WAN.

Not goals: recursive resolving (it only forwards), DNSSEC validation (the DO/AD/CD bits and RRSIGs are passed through), authoritative zones.

## 2. Conclusion: the service runs in the plugin's own worker process

`dns_core` declares `"worker": "dedicated"`, and the plugin library starts a service thread in its own worker process and opens the sockets itself. The main instance (the handler) only controls: it reads the configuration, gives the compiled configuration to the service thread, and reads statistics.

Why not the host's `net.socket` watch: every datagram would be an event from host to worker plus a call to send the answer, and the events of one plugin are serial, so one slow upstream would hold up all queries. Why not a service inside the host: the logic of a feature would move into the host, with one more fault domain on the path of resolving.

The price: the worker restarts together with the host in a hot restart, and DNS has a gap of about 1–2 seconds (like DHCP); the service stays alive because the host brings the worker back (see section 7); the plugin library's own sockets do not pass the host's `net_access` checks, and the declarations `net.udp` and `net.tcp` in the manifest only make the summary of permissions show what is true.

## 3. Structure inside the process

```
handler (main instance, serial)                 service thread (event loop, one thread)
  onReconcile / onResourceApply                   mio Poll:
    reads settings, upstreams, hosts                listening sockets (UDP + TCP per address)
    reads interface addresses (net.link.get)        TCP connections of clients
    compiles the Config                             upstream queries (one UDP socket with a random
    ── Control::Configure ───────────────────────▶   port each, TCP after a truncated answer)
  onAction status / lookup / flush                  heap of deadlines (waits forever when idle)
    ── Control::… ───────────────────────────────▶  cache, hosts, statistics
  onWake (restart after a panic)  ◀───────────────  host.post
```

- The event loop uses `mio` (a dependency the workspace has already), which is epoll on Linux and runs on Windows as well, so the tests with real sockets run on both.
- One thread: neither the cache nor the table of queries in flight needs a lock. On the test machine a cache hit is one `recvfrom`, one hash lookup and one `sendto`.
- No periodic timers: the expiry of cache entries is checked when they are queried, and when the cache is full the least recently used entry goes; the event loop waits with a timeout only while an upstream query is in flight or a connection (of a TCP client, or to an upstream over TLS) is open. A socket with a lot to read gets a bounded turn, and then the others, the timers and the control messages have theirs.
- F1: `veer_plugin::service::ServiceThread` (SDK) takes care of the thread's life cycle: starting it, sending control messages that wake it, stopping it and waiting for it when the plugin is unloaded or the instance destroyed, and telling the main instance through `host.post` when the thread panics. The UPnP plugin will share it later.

## 4. Handling a query

1. Parse the header and the question section. What is not a standard query (QR=1, opcode≠0, a number of questions ≠1) gets FORMERR / NOTIMP; packets that cannot be parsed are dropped.
2. **hosts**: a name in the local table is answered locally. A / AAAA return its addresses; when the name exists but has no address of this family, or another type is asked for, the answer is an empty NOERROR and nothing is forwarded (local names do not leak). PTR queries for local addresses are answered locally too.
3. **Cache**: the key is (name in lower case, type, class, DO bit) and, since 0.7.0, the client's view (16.2). On a hit the remaining TTL is written into every record, the client's ID is put in, and the answer is sent.
4. **Forwarding**: when a query for the same question is in flight, the client is attached to it (the upstream is not asked again); otherwise it is sent to the upstream group.
5. Checks of upstream answers: only when the source address (a connected socket), the ID and the question section match is an answer accepted; it is then cached by its TTL and sent to all waiting clients.

When an answer is larger than the UDP size the client can receive (the value declared with EDNS, 512 without EDNS, at most 1232), an empty answer with TC=1 is sent, and the client fetches it over TCP.

### Cache rules

- Positive answers: the TTL is the smallest of all records, limited to `min_ttl..max_ttl`.
- NXDOMAIN and empty NOERROR: `min(TTL, MINIMUM)` of the SOA in the authority section as in RFC 2308, at most `negative_max_ttl`; without an SOA they are not cached.
- Not cached: answers with TC=1 and other rcodes (SERVFAIL and so on).
- The capacity is limited by the number of entries (10000 by default) and the size of one entry (4096 bytes); when it is full, the least recently used entry goes.
- An expired answer can still be given while a new one is fetched, and answers in use can be renewed early; both are off by default (0.6.0, see 15.2).

### Upstreams

- What follows is about servers that are asked in plain DNS; those over TLS (0.6.0) are in 15.1.
- Every query opens a new UDP socket (the kernel assigns a random source port) and connects it to the upstream, which together with a random ID guards against forged answers.
- `race` (default): all servers of the group are asked at the same time, and the first valid answer wins. `order`: they are asked in order; when a server has not answered within `timeout_ms` (2 s by default) or has answered with a failure, the next one is asked. The server asked first is not given up: a valid answer that arrives late still counts.
- When an answer has TC, the same server is asked again over TCP.
- The total time limit is 5 s, after which SERVFAIL is returned. `timeout_ms` only decides when the next server is asked and does not end the query early.
- When a client repeats the same question after 800 ms, it is sent once more to the upstreams that have not answered (the first packet may have been lost).
- Upper limits: 512 queries in flight, 512 upstream sockets open at the same time, at most 64 clients waiting for the same question; queries beyond these get SERVFAIL at once. One client address gets at most a quarter of the queries, so that a device that asks for names nobody answers leaves room for the others; once it has half of the sockets, each further query of it gets one server at a time. This does not cover a DNS over HTTPS server that speaks HTTP/1.1 only and so takes four queries at a time: names it is slow with hold up the other queries to it, whoever asks. The groups of the followed VPN exits (16.3) together get at most half of the queries and half of the sockets, and each of several exits at most half of that.
- An answer of SERVFAIL / REFUSED moves on to the next server with `order`; when all servers answer like this, the last answer is returned to the client unchanged.

#### Servers that do not answer go to the back with `order`

- Every upstream server has two items of run-time state, kept with its statistics: the number of misses in a row, and the time until which it is demoted. When the list of servers or the strategy changes, both are rebuilt together with the statistics.
- A query fixes its own order when it starts to ask the upstreams: the servers that are not demoted first, in the configured order; the demoted ones after them, also in the configured order. The order does not change during a query.
- A miss is recorded:
  - when `timeout_ms` of a server has passed with this exchange still open (not a word came back) and the query goes on to ask the next one;
  - when the query reaches its total limit of 5 s with exchanges still open, once for each such server.
- Misses are recorded only with `order`; a server that is demoted already gets no more (one demotion counts once).
- The demotion after a miss lasts 30 s × 2^(count−1), at most 600 s: 30, 60, 120, 240, 480, 600 s.
- Any answer of this server to one of our queries (a valid one, a failure rcode, a truncated one with TC) sets the count to zero and ends the demotion. Failures without an answer, such as a refused connection, neither record a miss nor clear the count.
- When the demotion is over, the server is back at its place in the configuration; the count stays, and the next miss demotes it for longer, until it answers once.
- No timer is added and there is no periodic work: the time is looked at only when a query starts and at the moments above.
- `race` is not affected: all servers are asked at the same time, and no misses are recorded.
- In the statistics per upstream of the action `status`, `demoted` says whether the server is demoted at this moment.

## 5. Listening

`settings.listen_interfaces` lists the LAN interfaces (empty by default = it does not listen). The plugin reads the addresses of these interfaces and binds a pair of UDP / TCP sockets on every address (IPv6 link-local addresses with their scope) and not on the wildcard address: the source address of an answer is then always the address the client asked, and nothing is answered on a WAN address. Every socket is also bound to its interface with `SO_BINDTODEVICE`: Linux by default accepts packets to any address of the machine from any interface, so with only an address bound, packets from the WAN side could reach a LAN address (especially LAN addresses in a public IPv6 prefix) and be answered; bound to the interface, only queries that come in through this LAN interface are received.

250 ms after a change of addresses (a `net` event) the listeners are aligned again: new addresses are bound, those that are gone are closed, and unchanged ones are not touched. Addresses that cannot be bound (for example an IPv6 address still in DAD, or a port in use) are noted in the state and tried again after 2 s, doubling up to 60 s, until it works or the address is gone; once all are bound nothing is triggered any more.

The plugin uses only three timers of the host, all one-shot and none of them set when idle: aligning after a change of addresses (250 ms), trying to bind again (2–60 s), and the restart after the service thread has ended (see section 7).

TCP clients: a length prefix of two bytes, at most 64 connections, closed after 10 s in which no whole message arrived. When all are taken and a client connects that has clearly fewer than the one that has most, the connection of that one that was idle for longest makes room. A client that ends its sending side still gets the answers it waits for (since 0.7.1). While 128 KiB of answers wait for a client to take them, nothing more is read from it. The listening UDP sockets ask the kernel for a receive buffer of 1 MiB (in fact at most `net.core.rmem_max`), so that queries that arrive in the few milliseconds in which the service thread is not scheduled wait there instead of being dropped.

## 6. Resources and actions

| Resource | Contents |
|---|---|
| `settings` (one record, key `default`) | `enabled`, `listen_interfaces`, `port` (default 53), `cache_entries`, `min_ttl`, `max_ttl`, `negative_max_ttl`, `local_ttl`, `block_response` (`zero` / `nxdomain`, 1b); `stale_seconds`, `prefetch`, `query_log` (0.6.0, chapter 15); `follow_exits` (0.7.0, chapter 16) |
| `upstreams` (one per group, at most 16 groups) | `servers` (`223.5.5.5`, `119.29.29.29:53`, `[2400:3200::1]:53`), `strategy` (`race` / `order`), `timeout_ms`, `interface` (1b, can be empty), `through_exit` (0.3.0, see section 12); `bootstrap`, `proxy`, `proxy_username`, `proxy_password` and servers of the form `tls://` and `https://` (0.6.0, see 15.1); the group `default` answers names that no rule sends elsewhere |
| `hosts` (one per name) | `name`, `addresses`, `enabled`; a name that starts with `*.` stands for all names under this suffix |
| `rules` (1b, one per rule set, at most 32) | `name`, `enabled`, `action`, `upstream`, `domains`, `url`, `interval_hours`, `interface`, see 10.1; `category` (0.4.0, 13.4); `file`, `proxy`, `proxy_username`, `proxy_password` (0.5.0, chapter 14); `clients` (0.7.0, 16.1) |
| `list_state` (1b, written by the plugin, one per rule set with a subscription or a file, with the same key) | See 10.6 |
| `status` (written by the plugin) | `state`, the state and the error of every listening address, `upstreams`, `strategy` (these two of the group `default`), `groups` (`key`, `servers`, `strategy`, `interface` of every group), `rules` (number of rule sets in effect), `block_response`, `hosts` (number of local names in effect), `problems`, `restarts`; since 0.2.1 also `interfaces` (the listening interfaces of the settings) and `port`, which are written when it is disabled too; since 0.7.0 `follow`, see 16.3. It is also the resource of the service `dns.resolver` 1.0.0, which lan_core reads in 1c to decide whether a LAN has DNS on this router |

| Action | Description |
|---|---|
| `status` (query) | Statistics: queries, cache hits, local answers, forwarded, upstream timeouts, SERVFAIL, cache entries, average latency of the upstreams, queries in flight; since 1b also `blocked`, `entries` and `hits` of every rule set, the server statistics of every upstream group (`groups`), and `list_state` of every subscription (`lists`, with which the page shows the state of subscriptions without reading the resource `list_state`); since 0.5.0 `updating`, see 14.4; since 0.6.0 `stale`, `refreshes`, `connections`, and `error` per server, see chapter 15 |
| `lookup` (query) | Has the service resolve a name in the normal way and returns which step answered (hosts / cache / blocked / upstream), the rcode, the addresses and the time taken; with `rule` when blocked and `upstream` (the key of the group) when forwarded, since 0.7.0 also for an answer from the cache; since 0.5.0 `through_exit`, see 14.5; since 0.7.0 `client` in the payload, see 16.3 |
| `flush_cache` | Empties the cache |
| `refresh_lists` (1b) | Checks the subscriptions now; with `key` in the payload only one, which can also be an uploaded file (0.5.0) |
| `interfaces` (query, 0.5.0) | The interfaces offered for upstream groups and downloads, see 14.1 |
| `file_verify` (query, 0.5.0) | Called by the host before it keeps or deletes an uploaded file, see 14.3 |
| `query_log` (query, 0.6.0) | The last queries, see 15.3 |
| `clear_query_log` (0.6.0) | Empties the query log; refused in read-only mode |

`problems` in the `status` record is a list of sentences for people about the parts of the configuration that are not in effect: local names that were refused (a wrong name or address, no address), listening interfaces that do not exist, listening interfaces without an address yet, no listening interface set, no upstream server set (only local names are answered); since 1b also: the interface that an upstream group is bound to does not exist, a `forward` rule set refers to a group that does not exist or has no server, a stored subscription table cannot be read (it is then downloaded again). Listening addresses that cannot be bound are not in `problems` but in the `error` of the address itself.

Values of `state`: `disabled` (`enabled` is false, the service does not run); `running` (the whole configuration is in effect); `degraded` (some items are not in effect, for example a listening address that cannot be bound, an interface without an address or a refused local name, while the rest works as usual).

## 7. Failures and degradation

- The service thread panics or returns by itself: `ServiceThread` catches it and calls `host.post`, the main instance counts it in `onWake` (`restarts` in `status`) and restarts the service after 1 s with the present configuration; from the fourth time on after 30 s.
- The worker process ends (killed, crashed, out of memory, or stopped by the host because a handler timed out): the service thread is gone with the process, and no handler comes to start it again. The host brings it back: when a dedicated worker ends while its plugin is still enabled, the host starts a new worker after about 250 ms and runs the plugin's reconcile, and `onReconcile` reads the configuration again and starts the service thread; when it keeps ending within two minutes, the wait doubles up to 30 s (`control.worker` in `docs/PLUGIN.md`). On the test machine it answered again less than 0.5 s after `kill -9` of the worker.
- No upstream is reachable: SERVFAIL, without falling back to expired cache entries unless `stale_seconds` is set (0.6.0, see 15.2).
- The plugin is disabled or uninstalled: the service thread is stopped and all sockets are closed. When the LAN still hands out this router as DNS then, devices cannot resolve names; in 1c lan_core says so when dns_core is not available and can fall back to the upstreams.
- An invalid configuration (no upstream, a wrong address): it is refused, and the service goes on with the previous one.

## 8. Tests and acceptance (1a)

- Unit tests (on Windows and Linux): parsing messages (loops of compression pointers, out of bounds, labels that are too long), rewriting TTLs, expiry and eviction in the cache, negative caching, matching hosts, checks of the configuration.
- Tests with sockets (loopback addresses, fake upstreams): forwarding, no query to the upstream after a cache hit, joining queries in flight, moving on after a timeout, TCP after TC, TCP clients, TC for large answers, adding and removing listeners when the configuration changes.
- Handler tests (`FakeHost`): the reconcile writes `status`, and the actions return statistics.
- Test machine (a real daemon and the plugin in a netns):
  - Checks one by one with `dig`: cache hits, TTLs counting down, TCP, hosts, empty NOERROR, PTR.
  - Load: cache hits ≥ 20k qps with p99 < 1 ms.
  - Idle: with DNS enabled and no queries, the worker process has no more wake-ups in 60 seconds than without it.
- Page: Playwright cases (state, saving settings, adding and removing hosts, the resolving test) and `npm test`.

The scripts for the test machine are in `scripts/dns-core-box/` (`inner.sh` starts the real daemon, the fake upstream `fakedns.py` and the clients in a netns; the load tool is `plugins/dns_core/examples/dnsload.rs`).

### Measured (2026-12-13, test machine: a VM with 4 vCPUs, kernel 6.12; clients, service and fake upstream in different netns on the same machine)

All 95 checks of functions, changes while running and recovery pass.

| Item | Result |
|---|---|
| Throughput of cache hits (16 clients sending continuously) | About 80k qps, nothing lost |
| Fixed rate of 20k qps, 10 seconds | All of 200 thousand queries answered; p50 about 60 µs, p90 about 210 µs |
| p99 at 20k qps | 12 runs: 0.77–1.34 ms, median 0.94 ms, 7 runs below 1 ms |
| For comparison on the same path, p99 at 20k qps | Minimal UDP echo 0.51–0.98 ms (median 0.62); dnsmasq 2.90 with a warm cache 0.84–1.17 ms (median 1.02) |
| Fixed rate of 40k qps | 0.03–0.2% lost (overflow of the receive buffer of the listening socket; the kernel's counter equals the number lost), p99 1.5–2.0 ms |
| CPU of the service thread (20k qps) | About 0.41 s per second, of which 0.05 s in userspace: about 2.7 µs per query for DNS itself, the rest in system calls for receiving and sending |
| Idle wake-ups (60-second window) | Worker 0.00 per second; daemon 0.50, 0.50 and 0.58 per second without the plugin loaded, with DNS off and with DNS on |
| Memory | PSS of the worker 1.8 MB, 2.6 MB after the load test |
| The first server does not answer with `order` | First new name 430 ms (`timeout_ms` 400), next new name 29 ms |
| Listeners follow the addresses | Answers 0.3–0.5 s after a new address appears |
| The worker is killed with `kill -9` | Answers again in less than 0.5 s without anybody calling it |
| The daemon restarts | Answers again 0.3–0.4 s after the start |

About the p99: the service itself is on a par with dnsmasq on the same machine, and the distance to the minimal echo is a few microseconds of work per query plus one cache lookup; the tail around 1 ms comes from the scheduling of the sender and the service thread on this small VM, where the p99 of the echo program itself is between 0.5 and 1.0 ms.

## 9. Later phases

- **1b**: see section 10.
- **1c**: see section 11.
- **1d**: DoT / DoH upstreams, a query log (off by default): see chapter 15.

## 10. 1b: blocking and upstreams by name

### 10.1 Rule sets

The new resource `rules`; every record is a rule set: a number of names with an action. The names come from `domains` in the record itself and from the (optional) subscription `url`, and both count together.

| Field | Description |
|---|---|
| `name` | Display name |
| `enabled` | Default true |
| `action` | `block`, `allow` (not affected by any blocking rule set), `forward` (to the given upstream group) |
| `upstream` | Required when `action` is `forward`: the key of a record in `upstreams` |
| `domains` | At most 2000. `example.com` stands for this name and all names under it; `=host.example.com` only for this one name; `*.example.com` and `.example.com` are the same as `example.com` |
| `url` | Subscription URL (`http` / `https`), can be empty |
| `file` (0.5.0) | The name of an uploaded file that is read instead of a subscription, see 14.3; `url` and `file` together are an error |
| `category` (0.4.0) | The categories to use when the subscription is a geosite.dat, at most 16, separated by commas, see 13.4; other formats ignore it |
| `clients` (0.7.0) | The clients it is for: addresses, networks or MAC addresses, at most 64; empty = everyone, see 16.1 |
| `interval_hours` | How often the subscription is checked, 1–720, default 24 |
| `interface` | The interface for downloading the subscription, empty = automatic (see 10.4 and 14.1) |
| `proxy`, `proxy_username`, `proxy_password` (0.5.0) | The proxy for downloading the subscription, see 14.2; the password is stored encrypted |

At most 32 rule sets. `settings` gets `block_response`: `zero` (default) or `nxdomain`.

### 10.2 The way of a query

The order is hosts → cache → rules → upstreams. The rules come after the cache, so that a cache hit does not pay for another table lookup; when the rule tables or the upstream groups change, the cache is emptied, so the result is the same as with "rules first", and new blocking takes effect at once.

When the cache has no entry:

1. The name matches any `allow` rule set: it is not blocked, go to step 3.
2. The name matches any `block` rule set: answered locally, not forwarded, not cached.
   - `zero`: `0.0.0.0` for A, `::` for AAAA, an empty NOERROR for other types (including HTTPS / SVCB).
   - `nxdomain`: NXDOMAIN.
   - The TTL is 60 s. The authority section of an empty answer and of NXDOMAIN has a made-up SOA (owner = the name asked for, MINIMUM 60), by which clients can cache it negatively.
3. Choosing the upstream group: of all `forward` rule sets the longest matching suffix of this name decides the group; with equal lengths the rule set with the smaller key; without a match the group `default`.

"Matches" means: for the name itself the table has an exact entry or a suffix entry; for each of its parent domains the table has a suffix entry. Exceptions inside a subscribed list (`@@||name^` of the AdBlock format) apply only to this list itself: when a name matches an exception of the list, this list does not match.

CNAME chains are not handled: only the name the client asks for counts, not the CNAME targets in the answer.

### 10.3 The shape of the tables

A table is a sorted array of `u64`, 8 bytes per entry: the 64-bit hash of the name, with the lowest bit as the flag for "suffix entry". The hash runs over the labels from right to left (`com`, `com.example`, `com.example.www`), so the hashes of all suffixes of a queried name come out of one pass; the hash function is fixed (FNV-1a plus one round of mixing), so compiled tables can be stored as they are. A lookup is one binary search per level of suffix. The chance of a collision of 64-bit hashes in a table of a million entries is about 10⁻¹³ per query, and its consequence would be one name blocked or forwarded wrongly.

A list of 500 thousand entries takes 4 MB. Every rule set has at most two tables (from the record and from the subscription), which are not merged. Tables are given to the service thread as `Arc`; replacing one means that the service thread swaps a pointer between two queries and empties the cache, without stopping and without losing a query; queries that are being forwarded finish by the old decision.

### 10.4 Subscribed lists

One answer of the host's `net.http.request` is limited to 4 MiB and its timeout to 15 s, a handler may take at most 20 s, and a handler that times out makes the host stop the whole worker (and DNS restarts with it). So downloads are done in pieces, with a bound on every step:

- Downloads run in an instance of `worker.dispatch` (named `lists`) and do not occupy the main instance, which goes on handling changes of addresses, status queries and saved settings.
- Every step sends one request with `Range` for 1 MiB (timeout 10 s) and parses it into hashes as it arrives; the original text is not kept. After a timeout the length is halved (at least 64 KiB) and tried again, at most 3 times at one position. A download fails that takes longer than 10 minutes plus one second per 4 KiB received: the other lists wait for it.
- The first piece is a conditional request with the last `ETag` / `Last-Modified` (values longer than 512 bytes are not kept), and 304 means no change. The following pieces have `If-Range`; when the server suddenly returns the whole file (it has changed), the download starts over.
- When the server does not support `Range`, a list of at most 4 MiB is fetched at once; for a larger one the error is that the list is larger than 4 MiB and the server does not support downloads in pieces.
- The plugin follows redirects itself (at most 5, also to other domains), because the host follows only those of the same origin.
- No compressed transfer is asked for; an answer with `Content-Encoding` is an error.
- When everything is there, it is sorted, deduplicated and written into a `blob` (key `list-<rule set key>`: a header of 16 bytes + table + table of exceptions), then the `list_state` record is written, and a one-shot timer wakes the main instance, which reads the blob and gives the new table to the service thread. On a failure the old table stays as it is.
- Upper limits: 1 million entries and 64 MiB per list (8 MiB for the binary rule sets, see 13.5). Beyond them it is an error, nothing is cut off.
- An answer in which not a single name was recognized (an error page, a sign-in page) counts as a failure, and an empty table does not replace the last good one.

The interface and the resolving: `net.http.request` needs an interface. When `interface` is empty, the plugin does a UDP `connect` in its own process to the first server of the group `default` (which sends no packet), looks at the local address the kernel chose and takes the interface that has it; without an upstream server it does the same with `1.1.1.1`. The host name is resolved by the servers of 14.1 (before 0.5.0 by the first server of the group `default` only), or without any by the host's system resolver.

Lines it recognizes (the formats added in 0.4.0 are in chapter 13):

| Format | Example | Meaning |
|---|---|---|
| hosts | `0.0.0.0 ads.example.com` (the same with `127.0.0.1`, `::`, `::1`) | Only this one name; every name counts when a line has several; `localhost` and the like are skipped |
| Domains | `example.com`, `*.example.com`, `.example.com` | The name and all names under it |
| AdBlock | `\|\|example.com^`, `\|\|example.com^$important` | The name and all names under it; lines with other modifiers, paths or wildcards are skipped |
| AdBlock exception | `@@\|\|example.com^` | An exception of this list |
| dnsmasq | `address=/a.com/b.com/0.0.0.0`, `server=/a.com/1.2.3.4`, `local=/a.com/` | The name and all names under it; the address or server in the line is not used |

Lines that start with `#`, `!`, `;` or `//` and ` #…` at the end of a line are comments. Names have to be ASCII (internationalized names as punycode), with labels of at most 63 bytes and at most 253 in total. Lines that are not recognized are counted and skipped; the number is in `list_state`.

Schedule: one one-shot timer of the host, `dns_core_lists`, set for the subscription that is due first; without subscriptions it is not set. After a failed check it is tried again after 5 minutes, doubling up to 6 hours, and after a success `interval_hours` applies again. After a restart of the daemon the tables are loaded directly from the blobs without the network; a subscription that never succeeded is fetched right after the start. Before the step that reads a whole list, `list_state` gets the mark `reading`. When the plugin starts and finds it, reading that list was cut off, perhaps because it took longer than a handler may, which ends the worker: this counts as a failed check, and the list waits for its retry instead of ending the worker at every start.

### 10.5 Upstream groups

Every record in `upstreams` is a group: `default` answers the names that no rule sends elsewhere, the other keys are referred to by `forward` rule sets. The new field `interface` binds all upstream sockets of the group (UDP and TCP) to this interface with `SO_BINDTODEVICE`, so that some names are always resolved over a certain line or VPN exit; when the interface does not exist, queries of this group fail (SERVFAIL), with an entry in `problems`. `race` / `order`, `timeout_ms` and the memory of demotions of `order` are separate for every group.

When a `forward` rule set refers to a group that does not exist or has no server, the rule set is not in effect (`default` is used), with an entry in `problems`.

### 10.6 Resources, actions, state

| Resource | Contents |
|---|---|
| `rules` | See 10.1 |
| `list_state` (written by the plugin, one per rule set with a subscription or a file, with the same key) | `state` (`never` / `ok` / `error`), `format` (see 13.1), `entries`, `exceptions`, `skipped`, `bytes`, `fetched_at`, `checked_at`, `next_at`, `error`, `failures`, `etag`, `last_modified`, `url_hash`, `revision`, `reader` (see 13.6) |

| Action | Description |
|---|---|
| `refresh_lists` | Checks the subscriptions now; with `key` in the payload only one |
| `status` | Adds `blocked` (number of blocked queries), `entries` and `hits` of every rule set, and the server statistics of every upstream group |
| `lookup` | Adds: `source` can be `blocked` (with `rule`), and `upstream` (the key of the group) when forwarded |

New permissions: `net.http`, `net.dns` (to give a server for resolving subscription URLs), `blob`, `worker`; the operations of `net_access` get `http` and `dns`.

### 10.7 Tests and acceptance (1b)

- Unit tests: the hash and suffix matching, parsing of every format (with lines split between pieces, overlong lines, non-ASCII), exceptions, the binary search in the tables, the order of the actions (allow beats block, the longest suffix chooses the group).
- Tests with sockets: two fake upstreams chosen by suffix; the two kinds of answers for blocked names; the cache is emptied after the rules change; `lookup` reports the source.
- Handler tests (`FakeHost`): downloads in pieces (206, 200 without Range support, 304, a file that changes midway, redirects, halving after a timeout, over the limit), the round trip of the blob, the old table staying after a failure, when the timer is due and its backoff.
- Test machine:
  - Two fake upstreams are chosen correctly by suffix, one of them in a group bound to an interface and reachable only through it.
  - Both kinds of answers, `zero` and `nxdomain`.
  - A subscription with 500 thousand entries: resident memory of the worker < 30 MB (measured after loading and after 3 refreshes in a row).
  - Replacing the tables again and again during queries at a fixed rate: no query is lost.
  - The daemon restarts after the subscription server was stopped: the tables come from the blobs, and blocking works as usual.
  - No additional idle wake-ups with rules.
- Page: adding, changing and deleting rule sets, the state of subscriptions, updating now, the kind of answer for blocked names, upstream groups; Playwright cases and `npm test`.

#### Measured (2026-12-13, the same test machine)

All 143 checks of functions, load, idling, rules and changes while running pass.

| Item | Result |
|---|---|
| Choosing by suffix | Names with a rule go only to the second upstream, the others only to `default`; a group bound to an interface reaches an upstream that only this interface can reach, and a group that is not bound returns SERVFAIL |
| Answers for blocked names | `zero`: A `0.0.0.0`, AAAA `::`, an empty answer with SOA for HTTPS, TTL 60; `nxdomain`: NXDOMAIN with SOA; exact entries do not block names under them; allow beats block |
| A subscription with 500 thousand entries (12.4 MB of text) | 12 requests for pieces, fetched and in effect after 2.3–2.8 s |
| Resident memory of the worker (PSS) | Without rules 2.0 MB; after loading 12.3 MB; after 3 refreshes in a row 12.7 MB; after 2 more refreshes and 10 changes of rules 12.7 MB; after a restart, loaded from the blob, 6.0 MB |
| Checking a list again that has not changed | One request, 304, the table is not touched |
| Queries while tables are replaced | 5000 qps for 40 s, with 2 refreshes and 10 changes of rules meanwhile: all of 200 thousand queries answered, p99 1.0 ms, at most 7.8 ms |
| The daemon restarts after the subscription server was stopped | The table comes from the blob, blocking works as usual, and not a single download request is sent |
| Idle wake-ups with rules (60-second window) | Worker 0.00 per second; daemon 0.58 per second (0.70 without rules) |
| The path of cache hits (without rules) | All answered at 20k qps, p99 1.23 ms; all answered at 40k qps; 87k qps with 16 clients sending continuously |

The path of cache hits has not become slower than in 1a: with the plugin libraries of 1a and 1b in turn, 5 runs each with the same script, the median p99 at 20k qps was 1.11 ms and 1.00 ms. Later that day the noise of the test machine was higher than at the acceptance of 1a (the median p99 of the minimal UDP echo went from 0.62 ms to 0.76 ms, of dnsmasq from 1.02 ms to 1.13 ms, and this service had 1.12 ms), so the check at 20k qps in the acceptance script is now p99 < 2 ms with at most 0.05% unanswered, and the comparison with the echo and dnsmasq is given by the `bench` part.

The listening sockets ask the kernel for a receive buffer of 1 MiB (in fact at most `net.core.rmem_max`): the 0.03–0.2% lost at 40k qps before were all buffer overflows in the few milliseconds in which the service thread was not running, and with the larger buffer nothing was lost at 40k qps in this run.

### 10.8 Notes on the implementation

- The download step by step: only the main instance can call `worker.dispatch`, so the instance `lists` cannot start its own next step. After each step it wakes the main instance with the one-shot timer `dns_core_lists_step` (10 ms, with the result of the step as its payload), and the main instance dispatches the next step; between two steps the instance `lists` keeps the state of the download in memory. During a download the main instance uses `dns_core_lists` as a watchdog: without a word for 60 s the attempt counts as failed.
- `list_state` is written only by the main instance (the instance `lists` writes only the blob), so that two instances never change the same record at the same time.
- When the key of a rule set is so long that `list-<key>` exceeds the 64 characters of a blob key, the name of the blob is `list-` plus the first 40 characters of the key and the 64-bit hash of the key. Keys that the page generates have at most 40 characters and never need this.
- When `interface` is empty, the `interface` of the group `default` is used first (if it has one), and then the method of 10.4.
- Memory used by downloads: glibc keeps large blocks that were freed for later, so after a download of 500 thousand entries the worker held about 9 MB more, and still more after repeated refreshes. `malloc_trim` is called once at the end of a download and once after the new table is in use (only with glibc; musl gives memory back itself), which brought the resident memory after a refresh on the test machine from 21 MB to 12.5 MB, and it no longer grows with the number of refreshes.

## 11. 1c: the DNS that the LAN hands out points to this router

Devices in the LAN get DNS addresses from DHCPv4 (option 6) and from RAs (RDNSS), and both are decided by the `dhcpv4_plans` / `ipv6_assignment_plans` that lan_core writes (the host answers DHCPv6 only for assignments of single IPv6 addresses, and a LAN with a /64 has none). The host reads only `dns_servers` in them and not `dns_mode`, so this phase changes two plugins: lan_core 1.6.0 gets `dns_mode: "local"`, and dns_core 0.2.1 says clearly which interfaces it serves. The host changes in one place only: the DNS servers that are handed out are no longer sorted (see 11.5).

### 11.1 On the side of dns_core (0.2.1)

- It registers the service `dns.resolver` 1.0.0 with the resource `status`. Other plugins find it with `plugins.services.resolve`: the host counts only plugins that are enabled and running as providers, so after the plugin is disabled or uninstalled this step finds nothing, and nobody has to guess whether an old record that was left still counts.
- `status` gets `interfaces` (the listening interfaces of the settings) and `port`. An entry for a listener exists only once its address is on the interface; at boot, before the bridge is built, there are none, but `interfaces` already names this LAN, by which lan_core knows "this LAN belongs to dns_core, it is only not bound yet".
- `onDeactivate` writes `status` as `disabled` (as when it is turned off in the settings). As soon as the record changes, lan_core gets `resource.changed` and does not have to wait for its check every 5 minutes.

### 11.2 On the side of lan_core (1.6.0)

New in the profile:

| Field | Description |
|---|---|
| `dns_mode: "local"` | Hands out the address of this router, answered by dns_core |
| `dns_local_backup` | Boolean, default `false`. When it is on, the DNS servers of the WAN follow after this router's address; devices may then ask those directly, and blocking and local names do not apply |

There are three cases, decided anew in every reconcile:

1. **dns_core does not serve this LAN**: the service is not found (not installed, disabled), `status.state` is `disabled`, `status.interfaces` does not have this bridge, or `status.port` is not 53. This is a state somebody chose: the DNS of the WAN is handed out as with `auto`, with the reason stated.
2. **It does, and it listens on the gateway address**: this router's address is handed out.
3. **It does, but the gateway address is not bound yet** (just after boot or a hot restart, or the port is held by another program): this router's address is handed out all the same, for at most 30 seconds; only when it is still not bound after 30 seconds does it fall back to the DNS of the WAN, with the error that dns_core reports.

The third case exists to avoid flapping: when the router restarts, the network ports of the devices go down and up with it and they do DHCP again at once, exactly in those few hundred milliseconds in which the bridge is there and dns_core is not bound yet. If the DNS of the WAN were handed out at that moment, devices would use it until they renew their lease, and blocking would not apply for that time. On the other hand a LAN must not stay without DNS while the port is held by something else, hence the limit of 30 seconds. The moment the waiting began is kept in lan_core's own `status` (`dns.local.pending_since_ms`), and when the time is up a one-shot timer (`lan_dns_grace`) has it decided once more.

Which address is handed out:

- IPv4: the DHCPv4 gateway address of this LAN (the address on the bridge; dns_core listens on every address of the interface).
- IPv6: an address on this bridge, not link-local, on which dns_core is listening; preferably the one within the assigned /64 (which is the gateway address the host configured), otherwise another global or ULA address; without any, no IPv6 DNS is handed out (devices can ask the IPv4 address for AAAA just as well). When a prefix has just arrived, the gateway address is not configured yet; it comes in only after the host has configured it, dns_core has bound it, its `status` has changed and lan_core has decided again, which takes about a second, and until then the RAs simply have no RDNSS. The host does not accept link-local addresses as DNS to hand out, so they are not used.
- This router's address comes first, and with `dns_local_backup` on, the DNS of the WAN follows. When there is no local IPv6 address, the IPv6 DNS of the WAN is handed out only with the backup on; otherwise IPv4 would use this router and IPv6 the upstream, which would be a way around it.

`status.dns` gets a part `local`: `state` (`active` / `pending` / `fallback`), `reason` (a reason for people, present when falling back or waiting), `code` (`not_installed` / `disabled` / `not_listed` / `port` / `not_bound`, by which the page chooses its hint), `ipv4`, `ipv6`, `backup`, `pending_since_ms`. `dns.mode` is `local`, and `dns.source` is `dns_core`, or `wan_core` after falling back.

The new action `dns_local_status` (a read-only query): for the name of a bridge it answers whether dns_core serves it now, whether it is bound, and the reason if not. The page asks once when the form is opened and when the name of the bridge changes, and decides with it whether "This router (dns_core)" can be chosen, so the rules are written only once, in the plugin.

Everything that has to trigger a new decision exists already: lan_core subscribes to `resource.changed` of the `status` of other plugins, and once the manifest has read permission for `status` of `dns_core`, changes of dns_core's state arrive too; the check every 5 minutes is the safety net. dns_core writes its `status` only when its configuration or its listeners change, and query counters are not in it, so it does not keep lan_core busy; without a profile in the `local` mode, lan_core does nothing on a change of dns_core's state (and does not read dns_core at all).

Devices that have a lease already are not told: after lan_core changes the address it hands out, they switch when they renew. After dns_core is stopped, devices that got this router's address cannot resolve names until they renew; the page says so in the description of "This router (dns_core)".

### 11.3 The page

- "DNS Distribution" of the LAN form has one more choice, "This router (dns_core)". When dns_core does not serve this bridge, it cannot be chosen, and below it are the reason and where to change it ("The DNS plugin is turned off", "br-lan is not among the DNS plugin's listen interfaces", "The DNS plugin does not use port 53"). Once chosen, there is the checkbox "Also hand out the upstream DNS as a backup", which says that it goes around blocking.
- The status card of a LAN has the button "Use this router as DNS", which changes `dns_mode` of this LAN to `local` and applies it in one click; when that is not possible, the button is greyed out with the same reason next to it. When it is `local` already, the state is shown here: active, waiting for dns_core, or fallen back to the upstream (with the reason).
- In read-only mode the button is as unavailable as the form.

### 11.4 Tests and acceptance (1c)

- Unit tests (`FakeHost`): what each of the three cases hands out; the wait of 30 seconds and falling back at its end; choosing the IPv6 address; the backup switch; `auto` / `manual` / `disabled` give the same results as 1.5.5; the answers of `dns_local_status`; the `status` fields of dns_core, registering the service, writing `disabled` when it is disabled.
- Test machine (the new part `lan` of `scripts/dns-core-box`; wan_core has a static session with a prefix and DNS, and on the device side a script sends DHCPDISCOVER and RS directly and reads the options back):
  - `local` with dns_core listening: option 6 is the gateway address; the RDNSS of the RA is the gateway address in the /64; the device asks the addresses it got, and local names are resolved.
  - dns_core turned off, or this bridge removed from its listening interfaces: within a few seconds both places change to the DNS of the WAN, with the reason in `status`; after turning it on again they change back to this router's address. The time for each way is measured.
  - Port 53 held by another program: this router's address is still handed out for 30 seconds, then it falls back.
  - The backup switch: this router's address first, the DNS of the WAN after it.
  - The daemon restarts, or the worker of dns_core is killed with `kill -9`: the address handed out is this router's all the time, without a moment of the upstream.
  - No additional idle wake-ups in the `local` mode.
- Page: the choice in the form when available and when greyed out, the button on the card, how the three states are shown; Playwright cases and `npm test`.

### 11.5 Notes on the implementation

- The manifest of dns_core has one more compatibility feature, `control.typed_services.v1`: the host requires plugins that register services to declare it.
- lan_core does not have to list dns_core as a dependency, not even as an optional one: `resource_access` only grants access, and the host checks only how it is written and does not require the other plugin to be installed; optional dependencies are skipped in all checks and serve only to deliver `plugin.lifecycle` events, which lan_core does not subscribe to. Whether the `resource.changed` of a `resources.set` in dns_core is delivered is decided by the host by whether the subscriber has the permission `get` / `list` for this resource, so after `get` was added for `dns_core/status`, the subscription to `status` that lan_core already had receives it.
- The order of what is handed out: the host used to sort the DNS servers to hand out as strings (DHCPv4 in `normalize_managed_network_ipv4_dns_servers`, RA in `normalize_plugin_ipv6_dns_servers`, inherited from the Go version), and with the backup on `10.0.0.53` would come before `192.168.60.1`, so that devices would ask the upstream first. For RAs they were sorted once more when the DNS of several plans on the same interface is merged (`crates/veer-netservice/src/ipv6_runtime.rs`). This phase removes the sorting in all three places and keeps the order of the plan (deduplication and the limit of 8 stay). This also changes: `auto` hands out the order of the WAN, `manual` the order that was entered, and so does DHCPv4 DNS entered by hand in a managed network. 5 results of the fixtures that compare with Go were changed by hand for this (two in `crates/veer-managednet/tests/fixtures/ipv4.json`, three in `crates/veer-app/tests/fixtures/plugin_plans/results.jsonl`).
- The `code` while waiting (`pending`) is `not_bound` as well, by which the page shows that it waits for dns_core to bind. When dns_core has registered its service but not written `status` yet, it counts as `not_installed`.
- The 30 seconds count from the first time it was found not to be bound. The beginning is kept in `dns.local.pending_since_ms`, also after falling back, so later reconciles do not start waiting again until it is bound.
- The timer `lan_dns_grace` is set only while a `local` profile is waiting, for the beginning plus 30 seconds plus 50 ms. Without a `local` profile, lan_core clears this timer only if this instance has set it, so the other modes have no additional calls at all; a timer left over from before a restart of the instance only causes one more reconcile.
- `dns_local_backup` is written into the profile only in the `local` mode or when the record had the field before; the profile records of the other modes are the same as in 1.5.5 to the letter.
- The IPv4 address: with DHCPv4 on and a gateway CIDR it is the gateway address (`dhcpv4_gateway`, or the address of `dhcpv4_cidr` when that is empty), and "bound" is decided by the listener of this address; without DHCPv4, any address on the bridge that is listening counts as bound, and no IPv4 is handed out. `bound` of `dns_local_status` is whether any address on the bridge is listening.
- Global or ULA IPv6 addresses outside the /64 are used as well, but after those within the /64 (as in 11.2).
- When the page gets an error from `dns_local_status` (for example from an older lan_core), the choice "This router (dns_core)" is not greyed out, and the plugin decides. The hint with the reason has the style of a warning only when `local` is chosen; in the other modes it is an ordinary description.
- In the part `lan` on the test machine wan_core writes a usable static session with `apply_session` (its local interface is its own dummy `veert0`) and not with `prepare_handoff`: the `status` that the latter writes has no prefix and no DNS and is disabled, so lan_core could not read any DNS. The exit of the LAN is given with `wan_egress_interface: wan0` of the profile. The host answers DHCPv6 only for assignments of single IPv6 addresses, and a LAN with a /64 gets no DHCPv6 answer, so the DHCPv6 check runs only when there is an answer.

### 11.6 Measured (2026-12-13, test machine, part `lan` of `scripts/dns-core-box`; the device is in a netns behind the bridge `br-t`, and a script sends DHCPDISCOVER and RS and reads the options back)

The complete acceptance (`func load idle rules lan change`) passes with all 191 checks, 51 of them in the part `lan`; the daemon log has 325 lines without a panic or an error line.

| Item | Result |
|---|---|
| Switched to `local` (dns_core listening) | 38 ms after applying, option 6 is the gateway address; the RDNSS is the gateway address in the /64, `2001:db8:60::1`; state `active` |
| The device asks the addresses it got | Local names are resolved on both the IPv4 and the IPv6 address |
| DHCPv6 | No answer (the host does not answer DHCPv6 on a LAN with a /64, and IPv6 DNS comes only by RDNSS) |
| dns_core turned off / on in its settings | After 289 ms both places change to the DNS of the WAN (`fallback` / `disabled`); back 285 ms after turning it on |
| The plugin dns_core disabled / enabled | Away after 38 ms (`not_installed`); back after 43 ms |
| The bridge removed from / added to the listening interfaces | Away after 284 ms (`not_listed`); back after 289 ms |
| Port 53 held by another program | The gateway address for the first 30 seconds (`pending` / `not_bound`); at 30.4 seconds it falls back to the DNS of the WAN, with the error of dns_core in the reason (`Address already in use`) |
| After the port is free again | Back after 0.3–2.5 seconds in several runs. This number is optimistic: the apply of lan_core when it fell back caused an address event of the bridge, and dns_core bound again because of it. Without any event one has to wait for dns_core's own retry, whose interval doubles from 2 seconds to at most 60 |
| The backup switch | Option 6 is "gateway, DNS of the WAN"; the RDNSS is "`2001:db8:60::1`, DNS of the WAN", in the same order as in `status` |
| The worker of dns_core killed with `kill -9` (option 6 read every 200 ms) | The gateway address all 63 times |
| The daemon restarts (the same) | The gateway address all 124 times; the API is back after 444 ms, state `active` |
| Idle wake-ups (60-second window, daemon + worker) | `auto` 0.68 per second, `local` 0.60 per second |

The sample for `auto` has to start about 15 seconds after the bridge port joined: the kernel reports the state of the port once more then, and lan_core applies once because of it; inside the window this gives about 6 per second, while all windows after it give 0.6.

#### Run again (2026-12-13, with a daemon that has the kernel dataplane)

The daemon of the run above was built without the eBPF objects: the work tree had no object files, the build only warns, and the daemon starts as usual with `kernel dataplane unavailable` in its log, without a kernel dataplane. The acceptance script now has one more check and fails when the daemon has no dataplane. The whole set was run again with a daemon that has the dataplane: all 192 pass (the 191 from before and this one), and the daemon log has 328 lines without a panic.

Compared with the table above:

- The times for switching have not changed: to `local` 37 ms; off / on in the settings 289 / 286 ms; plugin disabled / enabled 42 / 44 ms; bridge removed / added 298 / 292 ms; with the port held it falls back after 30.5 seconds, and 2.5 seconds after the port is free it is back.
- Option 6 read every 200 ms while the daemon restarts: the gateway address 116 times out of 117, and no answer once (in the previous run all 124 were answered); the DNS of the WAN never appeared. The API is back after 456 ms.
- Idle wake-ups: `auto` 0.60 per second, `local` 0.60 per second.
- The PSS of the daemon is 26–28 MB (18–20 MB in the previous run); the difference is the dataplane. The peak at the start is 48 MB.
- The p99 of the load part at 20k qps was 1.62 ms in this run, higher than in the runs before (0.9–1.4 ms). In the same period the load part was run 3 times each in turn with a daemon without and with the dataplane: 1.18 / 1.29 / 2.43 ms without, 1.12 / 1.28 / 1.37 ms with it. The difference is within the noise of the test machine at that time and has nothing to do with the dataplane.

## 12. Names that use the VPN exit (0.3.0, together with vpn_core 0.21.0)

The direct rule sets of vpn_core let domestic destinations through by address (4.11 of its [DESIGN-V2.md](../vpn_core/DESIGN-V2.md)). A website abroad that uses a domestic address is let through by mistake, and only who resolves the name can tell. So upstream groups get the switch `through_exit` ("These names use the VPN exit" on the page; the group `default` can have it as well): the addresses this group resolves are written into two kernel tables of vpn_core, by which the steering program pulls them back to the exit. The usual setup is a rule set with names abroad that forwards to an upstream group abroad, with this switch on for that group.

### 12.1 What is written, and when

- It is written after the service thread has received the upstream's answer and before it is sent to any device: when a device gets an address, the table has it already. `wire::addresses` takes the A and AAAA records of the answer, `ipv4hint` and `ipv6hint` of HTTPS / SVCB records, and the addresses that come along with HTTPS / SVCB, 128 per answer at most; addresses of name servers in the authority section are not taken.
- An entry is valid for the TTL of the answer (after the plugin's lower and upper limits) plus 1 hour. Answers of these groups get a TTL of at most 1 hour, or a few names with a TTL of a day would fill the table. When the previous entry has more left than the TTL plus half an hour, it is not written again: repeated queries cause no system calls.
- Cache hits write nothing, except for answers past their TTL (15.2). When a table is new (vpn_core has just started to use direct rule sets, or was loaded again), the answers in the cache that belong to these groups and have not expired are written once, so that the addresses that devices hold are in the table as well.
- Changing the switch of a group empties the cache like any other change of the group.

Every entry is one `bpf` system call, made directly on the service thread without the host: the descriptor of the table comes from the host's `ebpf.mapOpen(…, {plugin: "vpn_core"})` ("Sharing maps between plugins" in PLUGIN.md).

### 12.2 Full and expired

`src/exits.rs` remembers the addresses it has written with their times of expiry. There is no timer:

- When a new address is written and the number of entries has reached twice that after the last clean-up (at least 4,096), or the last clean-up was an hour ago, expired entries are deleted, starting with the one that expired first, at most 1,024 at a time (the service thread pauses a few milliseconds for it); what is left over waits for the next new address. The steering program extends entries that are in use, so the value in the kernel is read before deleting.
- When the kernel says that the table is full (32,768 entries), the 1,024 entries that expire first are deleted, whether they have expired or not.
- After a restart the table is read once, and its entries are used on.

### 12.3 Without the tables

Resolving works as usual, only the addresses are not pulled back to the exit. `exits.state` of the action `status` gives the reason, and `stats.exits` the number of entries, writes and failures and the last error:

| `exits.state` | Meaning |
|---|---|
| `off` | No group has this switch on |
| `unsupported` | The host does not have `ebpf.map_share.v1`; the page suggests an upgrade |
| `waiting` | vpn_core does not share: it is not installed, not enabled, or its plan has no direct rule sets. In the last case everything uses the exit anyway, which is not a problem, and the state stays `running` |
| `active` | Writing |
| `failed` | Opened but not usable, with the error in `exits.error` and a warning in the log |

dns_core tries to open the tables when it applies its configuration and afterwards follows changes by the event `plugin.vpn_core.proxy_addresses` of vpn_core; it does not matter which of the two starts first. New permissions are `ebpf.map_read`, `ebpf.map_write` (usable only on tables that another plugin shares with it; it has no eBPF objects of its own) and `plugin.event`.

### 12.4 Limits

- Other websites on the same address use the exit too while the entry is valid.
- It works only for devices that resolve with dns_core; DoH built into a browser does not pass here.
- It affects only devices that vpn_core steers; others go direct as usual.

For the results on the test machine see 4.12 of DESIGN-V2.md of vpn_core.

## 13. Rule sets in the formats of other projects (0.4.0)

Public domain lists are mostly published for the proxy cores and for other routers. A subscription of a rule set can be any of them; what is done with the names stays the same: block, allow or forward to an upstream group, whose names can use the VPN exit (chapter 12).

### 13.1 The formats and how they are told apart

The format comes from the content. The file name, the `Content-Type` and a setting play no part, so the URL of a file that a project later publishes in another format goes on working.

| `format` | What it is | How it starts |
|---|---|---|
| `srs` | sing-box binary rule set, versions 1 to 5 | `SRS` and a version byte |
| `mrs` | Mihomo binary rule set with the behavior `domain` | The magic number of zstd |
| `geosite` | `geosite.dat` of V2Ray / v2fly | The first category: its length, its name, its first domain |
| `json` | sing-box source rule set | `{` |
| `yaml` | Rule provider of Clash / Mihomo | Text with a line `payload:` or `rules:`; from there on only the entries of that list count |
| `text` | Everything else, line by line | |

A gzip file is an error, like a compressed transfer (10.4). JSON and the binary formats show whether they are whole: a file that is cut off or damaged is an error, and the last good table stays.

### 13.2 Lines of text and YAML

Besides the lines of 10.4 it recognizes the following, also mixed in one file:

| Source | Example | Meaning |
|---|---|---|
| Clash / Mihomo, domain list | `+.example.com`, `.example.com`, `*.example.com` | The name and all names under it |
| The same, a bare name | `example.com` | In YAML, and in a text file that has a `+.` line: only this one name. In other text files a bare name is an ordinary line of a domain list (10.4): the name and all names under it |
| Clash / Mihomo / Surge rules | `DOMAIN,example.com`, `DOMAIN-SUFFIX,example.com,Proxy` | Only this one name; the name and all names under it. What follows the name is not used |
| Quantumult X rules | `HOST,example.com`, `HOST-SUFFIX,example.com,proxy` | The same |
| v2fly domain-list-community | `full:example.com`, `domain:example.com`, `example.com` | Only this one name; the name and all names under it. `@attr` and `&group` at the end are removed, in the form of its releases too (`domain:example.com:@ads,@cn`) |
| dnsmasq | `server=/.example.com/1.2.3.4`, `server=/*.example.com/1.2.3.4` | The name and all names under it |

Of YAML it reads block lists with one entry per line, with or without quotes; a list written in one line (`payload: ['a', 'b']`) is not read.

### 13.3 What is used of a rule set

Only names and suffixes can be looked up in the tables (10.3). The rest is handled so that a list never covers more than it says, except for the first point below:

- **Suffixes cover the name itself.** Where a format has "only what is under the name" (`.example.com`, `*.example.com`, `DOMAIN-SUFFIX` with a dot, the corresponding entries in `.srs` and `.mrs`), the name itself is taken along, as it always was for plain lists.
- Keywords, patterns and wildcards inside a name are skipped and counted, and so are `include:` lines: a data file of domain-list-community is not complete by itself, the published `geosite.dat` is.
- Addresses (`ip_cidr`, `IP-CIDR`) are skipped. An `.mrs` of the behavior `ipcidr` or `classical` is an error, because it has no names to use.
- A rule of sing-box counts when the names alone decide it. `domain`, `domain_suffix`, `domain_keyword`, `domain_regex` and `ip_cidr` are alternatives, so the names of such a rule are used and the rest is skipped. A rule with any other condition (port, process, network, …) or with `invert` is left out as a whole and counts as one skipped entry. Of logical rules, `or` without `invert` is used with the same test for each of its rules; `and` is left out.

`skipped` in `list_state` has the number, and the page shows it next to the format.

### 13.4 The categories of a geosite.dat

A `geosite.dat` has over a thousand categories, and together they cover names for opposite purposes. So `category` is required when the file has more than one: `cn`, or several separated by commas (`cn, geolocation-!cn`), in any case. `google@ads` takes only the domains of `google` that are marked `ads`. The prefix `geosite:` is allowed. Without `category` the error says that it is needed, and a category that the file does not have is an error that names it.

The categories that were not asked for are passed over without being kept, and the download ends as soon as the last one asked for has been read.

Changing `category` changes `url_hash`, like another URL: the list is fetched again, and the old table does not count for the new setting.

### 13.5 Limits and memory

| | Limit |
|---|---|
| Entries of a list | 1 million, repeats included |
| File as text, YAML, JSON or geosite.dat | 64 MiB; read while it arrives, never kept |
| File as `.srs` or `.mrs` | 8 MiB; has to be whole before it can be read |
| `.srs` unpacked | 64 MiB in total, unpacked 16 KiB at a time; one set of names at most 16 MiB; 128 million characters of names |
| `.mrs` unpacked | 16 MiB; 128 million characters of names |
| A line | 4 KiB; longer ones are skipped |
| JSON | 64 levels; longer strings than 1 KiB are skipped |
| A domain of a geosite.dat | 4 KiB; longer ones are skipped |

A limit on the file is an error as soon as the size is known, with ranged downloads after the first part. A length or a number inside a file takes no memory before the data is really there, so a small file with large numbers in it, or one that unpacks to very much, ends with an error and not with the memory of the router.

The set of names in `.srs` and `.mrs` is a trie of the reversed names in two bitmaps. Before it is walked the bitmaps are checked to have as many nodes as a tree has, and the walk passes every branch once and goes at most 256 characters deep; so it ends for any input. A file of a few KiB can still hold millions of long names that share their ends, so the walk counts its steps and the characters of all names, also of those that do not count in the end, and stops with an error at 128 million.

The largest file that all limits allow needs about 35 MiB while it is read, and 8 MiB afterwards for the million entries. Measured on a desktop PC with files at the limits (2026-12-20, test `the_largest_files`): 999 thousand names as `.srs`, 7.0 MiB that unpack to 14.4 MiB, took 35 MiB at the peak and 0.9 s; a million names as text (56 MiB) 8 MiB and 0.6 s, as JSON (49 MiB) 8 MiB and 0.4 s.

### 13.6 Lists that an earlier version read

`list_state` has the version of the reader (`reader`, 2 since 0.4.0) that made the table. The table of an earlier version serves on after the upgrade, without a download at once; at its next regular check the list is fetched whole instead of with the last `ETag`, because it can be read differently now (the dnsmasq lines of 13.2, the bare names next to `+.`).

### 13.7 Tests

- `src/formats/tests.rs` reads every format in parts of 1 byte, 7 bytes, around the 512 bytes used for recognizing it, and whole.
- The binary files in `src/formats/data/rulesets.txt` were written by the code of sing-box 1.14.9 and Mihomo 1.19.34 (`rulesets.go` beside it, which also makes the geosite.dat), with 1500 names in the larger ones.
- Damaged input: every cut and several changed bits at up to 400 places of each of these files, bitmaps that are no tree, counts without data, JSON that ends early or is nested 100 thousand deep, files that unpack to more than the limits, more than a million entries in every format, files over the limit of their format.
- The download (`list_tests.rs`): the size limit of the format, a geosite.dat that is read only as far as needed, a changed `category`, a table of an earlier reader.

## 14. Downloads over an exit or a proxy, uploaded lists, and what the page tells (0.5.0)

### 14.1 The interface

Public lists are often on servers that cannot be reached from the main line. `interface` of a rule set, and of an upstream group, can be any interface of this host, also that of a VPN exit. The page offers them in the field (a `datalist`, so any other name can be typed: an interface may appear later). The action `interfaces` supplies the choices: the interfaces that have an address other than a link-local one, without `lo`, with whether they are up; those of vpn_core's applied exits come last and have the name of the exit. They are read from vpn_core's resource `egress_target_plans` (permission `plugin.resource`, `resource_access` for `list`); without vpn_core there are just no exits.

The host name of the URL is resolved over the same interface, by at most 4 servers that are asked in this order (`resolvers` of `net.http.request`): the servers of the upstream groups bound to this interface; when it is a VPN exit, 1.1.1.1 and 8.8.8.8, because the servers of the LAN may not be reachable there and may answer for the country they are in; the servers of the group `default`.

### 14.2 The proxy

`proxy` is `http://host:port` or `socks5://host:port` (`socks5h` is the same: the proxy always resolves the target's name). User name and password have fields of their own, and a URL with either is refused; `proxy_password` is a `secret_fields` entry, so it is stored encrypted and the page sees only that there is one. The list is fetched with the fields `proxy`, `proxy_username` and `proxy_password` of `net.http.request` ("HTTP and SOCKS5 proxies" in PLUGIN.md); redirects go through the proxy as well.

- A proxy on this host (`localhost`, a loopback address or an address of one of its interfaces) is always reached over `lo`, also when the rule set names an interface: traffic to an own address never leaves over another one.
- Another proxy that is given by address is reached over the interface the rule set names, or over the one the kernel would use for it. The interface of the group `default` does not count here, unlike without a proxy.
- A proxy given by name is resolved as in 14.1.
- The host needs `control.http_proxy.v1` (SDK contract 41). An older host does not know the field and would fetch the list without the proxy; so the plugin asks for the feature first, and without it the list fails with a message and nothing is sent. The feature is not required in the manifest: everything else works on older hosts.

After a failed check, a changed interface, proxy, user name or password makes the list due at once instead of after the waiting time.

### 14.3 Uploaded files

The manifest declares the file area `rulesets` (`control.files.v1`): files of at most 64 MiB, at most 16 of them, which the page can list, upload and delete. A rule set with `file` reads one of them. The formats, limits and categories are those of chapter 13.

- Before the host keeps an upload it asks `file_verify`, which looks at the first 512 bytes and the size: empty files, gzip, archives and other binary data, web pages, and files over the limit of their format are refused with the reason. Whether the rest can be read shows when it is imported.
- The import runs like a download: an instance `lists`, steps of 1 MiB (`files.read`), the table in a blob, the state in `list_state`. A file never is in memory as a whole. Its SHA-256 takes the place of the `ETag`: when it changes between two parts, the import starts over, and in `list_state` it tells from which content the table was made.
- A file is imported once. It is imported again when its SHA-256 is another one, when the reader of the plugin is newer, when the categories change, or with `refresh_lists` and its `key`. There is no regular check and no retry, also not at the next start when reading it ended the worker (10.4): `next_at` is 0, and without other subscriptions no timer is set.
- Uploading under the same name replaces the file. The host has no event for this, so after `file_verify` has accepted a file that some rule set uses, the timer `dns_core_files` looks every 0.3 s whether the new content is in place (for 30 s at most) and then imports it. The old table serves until the new one is there, and stays when the new file cannot be read.
- `file_verify` refuses to delete a file that a rule set uses.

### 14.4 Progress

The action `status` has `updating`, with one entry for every list that is being read or waits for its turn, under the key of its rule set: `{"state": "running", "bytes": 3250586, "total": 8388608}` (`total` is 0 when the server does not give the size) or `{"state": "waiting"}`. It is kept in memory only, and the resource `list_state` is still written once per check, or twice when a list is read (10.4). The page shows it as a badge in the row of the rule set and asks once a second as long as there is an entry, otherwise every 5 s as before.

### 14.5 What a lookup did

When the answer belongs to an upstream group with `through_exit` (chapter 12), from upstream or from the cache, the result of `lookup` has `through_exit`: `{"state", "addresses", "kept", "error"}`, with the number of addresses in the answer and how many of them are in vpn_core's tables. For other answers it is null. A lookup is treated like the query of a client, also in read-only mode: a new answer goes into the cache, and when its group has `through_exit` its addresses go into vpn_core's tables, for the TTL and an hour (12.1). This is a deliberate exception to the rule that a `runtime_query` writes no eBPF map ([PLUGIN.md](../../PLUGIN.md)): the tables belong to the cache. Leaving out only the tables would be wrong, for `kept` would report a failure that no client has, and a client that then gets the answer from the cache would connect without its addresses in the tables, because a fresh cache hit does not write them again.

| `state` | Meaning |
|---|---|
| `kept` | All addresses are in the tables |
| `partly` | Only some are; a full table drops those that end first (12.2) |
| `no_address` | The answer has no address, for example a TXT record |
| `waiting`, `unsupported`, `failed` | None is; the reasons are those of `exits.state` in 12.3 |

### 14.6 The page

- "List From" chooses between a subscription and a file, and only the fields of that source show. User name and password of the proxy appear when there is a proxy.
- The field for geosite categories shows when the file name of the URL or of the upload contains `geosite` or ends in `.dat`, when the list was read as a geosite.dat, or when categories are set. Otherwise there is a small button that opens it.

### 14.7 Tests

`list_tests.rs` runs the downloads and imports against a fake host with a web server and a file area: proxy fields and interfaces, the order of the resolvers, retrying after a changed route, files replaced before, during and after an import, files that are missing or no list, `file_verify`, `updating`. `tests.rs` has the states of 14.5 with fake kernel tables. The proxy client itself is tested in the host (`plugin_control_client/tests.rs`) against HTTP and SOCKS5 proxies on loopback. The page has a Playwright case for all of it in `plugin_pages.spec.js`.

Not tried yet: a download over a real VPN exit and through a proxy that other people run.

## 15. Upstreams over TLS, answers past their TTL, and the query log (0.6.0)

### 15.1 DNS over TLS and DNS over HTTPS

A server in `servers` can be `tls://name[:port]` (port 853) or `https://name[:port]/path` (port 443, path `/dns-query` when left out; a trailing `{?dns}` is accepted). Plain and encrypted servers can be mixed in a group, and `race` / `order` work as in chapter 4.

- TLS is done by the plugin itself (rustls, TLS 1.2 and 1.3), on the service thread and without blocking. The certificate is checked against the name, or the address, in the URL and the CA certificates of the system; without any (`ca-certificates` is not installed) these servers fail with that message. There is no setting that turns the check off and no fallback to plain DNS.
- DNS over HTTPS uses `GET` (RFC 8484) over HTTP/2 or, when the server speaks nothing newer, HTTP/1.1. Every question has the ID 0.
- A connection is kept, because setting one up costs several round trips. One connection carries up to 64 questions at once (over HTTP/1.1 one at a time); a server has at most 4, all servers together 64. A connection without questions is closed after 60 s, and nothing is sent to keep one open. A question whose connection ends is put once more over another one, within the 5 s of the query.
- A step that hangs is given up: 2.5 s for the name, 2.5 s for each address up to the end of the TLS handshake, 5 s without a word while a question is open. While more than 64 KiB wait for a server to take them, nothing more is read from it. After a failed setup the server rests for 250 ms, doubling to 4 s, so a dead server does not get a connection attempt per query. The last reason is in `error` of the server in `status`.
- **Bootstrap**: the address of a server given by name is asked from `bootstrap` (addresses, plain DNS), over the interface of the group. Left empty, the plain servers of the group itself take its place, then the bootstrap servers and the plain servers of the group `default`, then 1.1.1.1, 8.8.8.8 and 223.5.5.5. The address is kept for its TTL, at least 60 s, and still used afterwards when nobody answers. After a failed setup it is asked for again, whatever its TTL says.
- **Interface and proxy**: `interface` binds these connections as well. `proxy` is `http://host:port` or `socks5://host:port`, with the login in fields of its own and the password stored encrypted. The proxy resolves the names of the servers, so no bootstrap query is sent for them. A group with a proxy can only have encrypted servers: plain DNS over UDP would pass by the proxy, so this is refused instead of done silently.
- Rule-set downloads of the host need plain DNS servers (14.1); for a group with encrypted servers only, its bootstrap servers are asked.

### 15.2 Answers past their TTL, and answers renewed early

- `stale_seconds` (0 = off, at most 604800): for so long after its TTL an answer in the cache is still given, with a TTL of 5 s, while a new one is asked for in the background. When the upstreams are down, names that were used before go on working for this time.
- `prefetch` (off): an answer that was used at least twice and is asked for in the last tenth of its TTL is given as usual and renewed in the background, so names in constant use are not waited for.
- Both happen only because of a query. There is no timer and no list of popular names, and a name that nobody asks for any more is not renewed.
- Bounds: one answer is renewed at most every 5 s; at most 32 renewals run at once, and none is started while half of the 512 places for queries are taken; renewals for the groups of the followed VPN exits (16.3) get half of either limit, those for each of several exits at most half of that, and the queries of these groups keep neither those of the others nor those of another exit from starting. When a renewal fails, the old answer stays until `stale_seconds` are over. The memory is that of the cache, whose number of entries is limited as before.
- For groups with `through_exit` (chapter 12) the addresses of an answer past its TTL are written to vpn_core's tables again before it is sent.
- `status` counts `stale` (answers given past their TTL) and `refreshes`.

### 15.3 The query log

`query_log` (off by default) keeps the last 1000 queries of clients in the memory of the plugin's worker, less than half a megabyte. Nothing is written to disk; the log is gone when it is switched off, cleared, or the service is stopped. While it is off, a query costs one comparison.

An entry has the time, the client's address, name, type and rcode, the `source` (`hosts`, `cache`, `stale`, `blocked`, `upstream`, `failed`), the rule set (`rule`) and the upstream group (`upstream`) that decided, the server that answered, the time taken, and for groups with `through_exit` `exit`: the number of addresses and how many are in vpn_core's tables. Lookups of the page and renewals of 15.2 are not in it.

The action `query_log` reads it, newest first: `{"search", "rules", "result", "before", "limit"}`. `search` is part of a name, a client address or the key of a rule set; `rules` are keys that count as found too (the page knows the names of the rule sets, the log their keys); `result` is `all`, `blocked`, `upstream`, `cache` (also `stale`), `hosts` or `failed`; `limit` is at most 100. `next` in the result is the `before` of the next page, or null.

Who may use the panel sees which device asked for which name: that is why the log is off until someone switches it on.

### 15.4 The page

- The fields for bootstrap servers and the proxy appear once a `tls://` or `https://` server is in the list.
- The card "Query Log" is the last one. It has the switch, the search, the filter, "Refresh Log" and "Earlier Queries" (50 entries each). It is not refreshed by itself.
- "Allow" and "Block" in a row write the name into the rule sets `quick_allow` and `quick_block`, which are created on first use and are ordinary rule sets in the list above. A name is taken out of the other one. The page says so when another rule set still allows the name, and it writes nothing while the rule set is being edited or is disabled.

### 15.5 Tests

`doh_tests.rs` checks HTTP/2 and HTTP/1.1 as bytes, `secure_tests.rs` runs against real TLS servers on loopback (DNS over TLS, HTTP/2, HTTP/1.1): reused connections, bootstrap, HTTP and SOCKS5 proxies, wrong certificates and names, servers that hang at every step. The cache and the log have unit tests; `plugin_pages.spec.js` has a Playwright case for the log, the quick rules and the encrypted upstreams.

Not tried yet: public DoT and DoH servers, a proxy that other people run, and the load on the test machine.

## 16. Rule sets for clients, and names that follow the VPN exit of a client (0.7.0, together with vpn_core 0.24.0)

vpn_core steers what the router forwards. A query to port 53 of the router itself is not forwarded, so a client steered into an exit got the answers of the default uplink, for the wrong country, and its names left by that uplink. Now the server knows who asks: rule sets can be for certain clients, and the names of a steered client go to the DNS servers of its exit.

### 16.1 Rule sets for clients

A rule set can have `clients`: at most 64 addresses, networks (`192.168.2.0/24`, `fd00::/64`) or MAC addresses. It then applies only to queries of these clients; without the field it is for everyone, as before. With `clients` but no domains and no list it stands for every name, for example to send everything a child's device asks to a filtering upstream group.

The order of 10.2 stays: a rule set that does not apply to the client does not exist for it. Between forward rule sets the longest suffix wins, then one with `clients` over one without, then the smaller key; a rule set for every name is the shortest suffix there is.

### 16.2 Who asks

- The address is that of the query. The MAC address comes from the kernel's neighbour table, which is read by netlink, on the service thread and only for a query that needs it: when there are rules by MAC address, or a query over IPv6 meets rules by IPv4 address, or the other way round. It is read again when the last reading is 10 s old, or at once when the client is not in it (for the same client again after 100 ms). Several readings in a row may take 50 ms, beyond that reading takes at most a tenth of the time. A device that joins looks for the router's MAC address before its first query, and by that the kernel knows it. Nothing runs on a timer.
- A client is also known by the addresses of the other IP version that its MAC address has in the table: a rule for `192.168.1.20` holds when this device asks over IPv6, and a rule for one of its IPv6 addresses when it asks over IPv4. An address that the kernel has forgotten in the meantime still counts, up to 16 per device, until another device has it; an IPv4 address only for an hour when the kernel has another one of the device. So a client is also recognised that asks right after its entry went.
- **A client that may be steered while that cannot be told**, because the table could not be read, gets SERVFAIL and not the answer of the default uplink. The action `status` gives the reason in `problems` (the record does not have it).
- What a client gets differs only by its **view**: the limited rule sets that apply to it, and the upstream group of the names that no rule set forwards. The view is part of the key of the cache and of the queries in flight, so clients with the same view share their answers, and nobody is given an answer meant for others. Without rule sets for clients and without following there is one view, and a query costs what it did before.

### 16.3 Following the exits

`settings.follow_exits` ("Follow the VPN exit of a client" on the page, off by default):

- vpn_core writes the resource `steering_assignments` (key `current`, 4.15 of its [DESIGN-V2.md](../vpn_core/DESIGN-V2.md)): the interfaces it steers on, the client rules in the order of the plan (which of them decides is said below), and for every exit its local interface and its DNS servers (`resolvers` of its health check, by default 1.1.1.1, 8.8.8.8 and 9.9.9.9). dns_core reads it through `resource_access` and follows `resource.changed`; neither plugin calls the other.
- Every exit named there becomes an upstream group `vpn:<exit>` that exists only in memory: strategy `order`, 1.5 s per server, bound to the interface of the exit. When the exit is the TUN of a proxy core that takes over DNS, the core answers. The group takes `through_exit` (chapter 12) from the group `default` that it stands in for. An exit that is applied but swallows what it is sent keeps its queries open for the full 5 s; since 0.7.1 all exits together get at most half of the limits in chapter 4, and when several exits have servers, each of them at most half of that. The names of clients without an exit therefore still resolve, and so do those of the other exits as long as only one of them is silent.
- A client is assigned as in the steering program: its MAC address first, then the longest prefix, then the interface. "Direct" ends the search, and the client keeps the group `default`. For a query over IPv6 the address it comes from is looked up first, then the device's IPv4 addresses as the steering program would take their connections: when one of them is steered, by its prefix or by the interface, the names go there too. Over IPv4 the device's IPv6 addresses are looked at last, after the interface.
- Before the exit come the local names, `block` and `allow`, and every forward rule set that applies. A name that a rule set sends elsewhere does not follow the exit.
- **An exit that is not applied has no servers**: the names of its clients fail (SERVFAIL), as their connections do, instead of leaving by the default uplink. `problems` names the exit, and the state is `degraded`.
- **What cannot be read changes nothing**: when the assignments cannot be read, or the settings of dns_core itself cannot be used after a change, the last ones stay in force; changes of the steering are followed all the same. The state is then `degraded`, with the reason. When there are no last ones, because the assignments could not be read even once, any client may be a steered one: only local names and those of the rule sets are answered, the rest gets SERVFAIL. What the host could not do for a moment is tried again after 2 s, then at longer intervals up to a minute.
- An interface that vpn_core steers on and that joins a listening bridge later is noticed by `net.link`.

`follow` in the `status` record has the `state` and, per exit, `key`, `interface`, `servers` and `clients` (the number of client rules):

| `follow.state` | Meaning |
|---|---|
| `off` | Not switched on |
| `waiting` | vpn_core does not run, or is older than 0.24.0 |
| `unread` | Its assignments could not be read, not even once |
| `idle` | It steers no client on an interface this server listens on |
| `active` | Following |

The query log and the statistics name the group, and so does `lookup`; with `client` (an address on a listening interface) it resolves the way this client would. The page writes "VPN exit <name>" for these groups.

### 16.4 Limits

- A device that still has the router's MAC address does not say who it is, for example right after the router has restarted, or when it uses a further address. If neither the kernel nor dns_core knows that address, its queries of the first 100 ms are treated as those of a client without a MAC address; the kernel asks for it when the first answer is sent.
- A rule for an IPv4 address holds for queries over IPv6 only once the router has seen this address of the device, which it has not when the device has used nothing but IPv6 since the router started. The other way round, a rule for an IPv6 address holds for queries over IPv4 only once the router has seen that address, and up to 10 s later. A rule for the MAC address has no such gap.
- A rule for one IPv6 address of a device does not hold for queries from another of its IPv6 addresses, such as a temporary one, just as the steering does not. Use the MAC address or the network.
- MAC addresses are known only for devices that are attached to a listening interface directly, not for those behind another router.
- For a rule that vpn_core has for a port of a bridge, the port does not show in a query to the bridge. `problems` says so; use the device's MAC address or address instead.
- A device that uses a resolver of its own (DoH in a browser) does not ask here. What it sends to a resolver in the Internet follows the exit like all its traffic.
- An exit's DNS servers are IPv4 addresses, asked in plain DNS inside the exit.

### 16.5 The page

- The rule set editor has "Only for these clients" beside the domains; the table shows the clients under the name, and "All names" when there are no domains.
- The switch is in the settings, with its state and the exits beside it. The lookup has the field "Client IP".
- "Allow" and "Block" of the query log go on writing rule sets for everyone.

### 16.6 Tests

`clients.rs` and `rules.rs` have unit tests; `server_tests.rs` runs clients with different views against real sockets (shared and separate cache entries, questions in flight, an exit without servers, exits that never answer), `tests.rs` reading the assignments, the events and the states with a fake host; in vpn_core `tests/steer.rs` checks the record. `plugin_pages.spec.js` has a Playwright case at desktop and phone width.

On the test machine `scripts/vpn-box/run.sh follow` runs both plugins with a WireGuard exit, two clients on a bridge and DNS servers that each answer with an address of their own.

Result (83 checks, Debian 12, kernel 6.12):

- Each of the two clients gets the answers of its own way for the same name, also from the cache, over IPv6, and from a second address of the device. A rule for its IPv4 address holds over IPv6 even after the kernel has forgotten that address, and a rule for its MAC address at the first query after that.
- With settings that cannot be used, a change of the steering plan still arrives.
- After every change of the steering plan the first probe already got the new answers, about 150 ms after the plan was applied; most of that is the probe itself.
- Through a hot and a cold restart, with both clients asking all the time, no name of the steered client went to the server of the default uplink, and none of the exit's servers was asked over the uplink. Around each restart about 25 queries had no answer.
- An answer from the cache takes 62 µs at the median with following switched on or off.
