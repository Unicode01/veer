#!/usr/bin/env python3
"""Device rates of GET /api/devices against the wire (rates.sh).

  rates.py URL TOKEN SAMPLES INTERVAL MAC=PORT...

Polls GET /api/devices?connections=1 every INTERVAL seconds, as the devices
page does, SAMPLES times. Around each answer it reads the counters of each
device's port, the router's side of its veth: rx is what the device sent,
tx what it received. The page's rate is the change of the device's counter
over the change of sampled_at_ms (docs/DEVICES.md 7.3); the wire rate is
the change of the port's IPv4 bytes (bytes - 14 * packets, with the veth
offloads off so one packet is one frame) over the time between the reads.

Prints one line per window, device and direction, then
  MAXERR <percent>         the largest rate difference of a window where the
                           wire carried at least 100 kbit/s
  TOTALERR <percent>       the largest difference of the byte totals from
                           the first to the last sample
  CONNECTIONS <mac>=<n>... the counts of the last sample
"""
import json
import sys
import time
import urllib.request


def port_bytes(port):
    def read(name):
        with open("/sys/class/net/%s/statistics/%s" % (port, name)) as f:
            return int(f.read())
    return (read("rx_bytes") - 14 * read("rx_packets"), read("tx_bytes") - 14 * read("tx_packets"))


def main():
    url, token, samples, interval = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    ports = dict(arg.split("=", 1) for arg in sys.argv[5:])
    req = urllib.request.Request(url + "/api/devices?connections=1", headers={"Authorization": "Bearer " + token})
    rows = []
    next_at = time.time()
    for _ in range(samples):
        time.sleep(max(0.0, next_at - time.time()))
        next_at += interval
        before_t = time.time()
        before = {mac: port_bytes(port) for mac, port in ports.items()}
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.load(resp)
        after_t = time.time()
        after = {mac: port_bytes(port) for mac, port in ports.items()}
        wire = {mac: tuple((before[mac][i] + after[mac][i]) / 2 for i in range(2)) for mac in ports}
        devices = {d["mac"]: d for d in body.get("devices", [])}
        api = {mac: (devices.get(mac, {}).get("upload_bytes", 0), devices.get(mac, {}).get("download_bytes", 0)) for mac in ports}
        conns = {mac: devices.get(mac, {}).get("connections") for mac in ports}
        rows.append({"at": body.get("sampled_at_ms", 0) / 1000.0, "t": (before_t + after_t) / 2, "read_ms": (after_t - before_t) * 1000, "wire": wire, "api": api, "conns": conns})

    maxerr = 0.0
    for i in range(1, len(rows)):
        a, b = rows[i - 1], rows[i]
        dt_api, dt_wire = b["at"] - a["at"], b["t"] - a["t"]
        for mac in ports:
            for d, name in ((0, "up"), (1, "down")):
                api_rate = (b["api"][mac][d] - a["api"][mac][d]) * 8 / dt_api
                wire_rate = (b["wire"][mac][d] - a["wire"][mac][d]) * 8 / dt_wire
                err = abs(api_rate - wire_rate) / wire_rate * 100 if wire_rate >= 100e3 else None
                if err is not None:
                    maxerr = max(maxerr, err)
                print("window %2d %s %-4s page %9.3f Mbit/s  wire %9.3f Mbit/s  %s  (dt %.3f s, read %.1f ms)" % (
                    i, mac, name, api_rate / 1e6, wire_rate / 1e6, "err %.3f%%" % err if err is not None else "idle", dt_api, b["read_ms"]))
    totalerr = 0.0
    first, last = rows[0], rows[-1]
    for mac in ports:
        for d, name in ((0, "up"), (1, "down")):
            api_total = last["api"][mac][d] - first["api"][mac][d]
            wire_total = last["wire"][mac][d] - first["wire"][mac][d]
            if wire_total > 100000:
                err = abs(api_total - wire_total) / wire_total * 100
                totalerr = max(totalerr, err)
                print("total %s %-4s page %d bytes  wire %d bytes  err %.4f%%" % (mac, name, api_total, wire_total, err))
    print("MAXERR %.3f" % maxerr)
    print("TOTALERR %.4f" % totalerr)
    print("CONNECTIONS " + " ".join("%s=%s" % (mac, last["conns"][mac]) for mac in ports))


if __name__ == "__main__":
    main()
