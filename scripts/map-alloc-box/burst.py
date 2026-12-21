#!/usr/bin/env python3
"""New UDP flows as fast as raw sockets send them.

usage: burst.py <source> <destination> <first destination port> <destination
ports> <flows> <first source port> <processes>

Sends one datagram for each of <flows> flows: source ports from <first
source port> up, destination ports spread over <destination ports> ports
from <first destination port>, so that no one peer holds more NAT ports than
a small share of the window. The flows are dealt to <processes> processes
that send at once, each from a raw socket of its own with the IP header
written here (the kernel fills in its checksum, length and ID). Prints
"SENT <flows> <seconds>".
"""
import os
import socket
import struct
import sys
import time


def main():
    src, dst = sys.argv[1], sys.argv[2]
    dport0, dports, flows, sport0, procs = (int(v) for v in sys.argv[3:8])
    if sport0 + flows > 65536:
        sys.exit("source ports past 65535")
    saddr, daddr = socket.inet_aton(src), socket.inet_aton(dst)
    payload = b"veer-map-alloc"
    started = time.monotonic()
    children = []
    for p in range(procs):
        pid = os.fork()
        if pid:
            children.append(pid)
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        for i in range(p, flows, procs):
            udp = struct.pack("!HHHH", sport0 + i, dport0 + i % dports, 8 + len(payload), 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, socket.IPPROTO_UDP, 0, saddr, daddr)
            sock.sendto(ip + udp, (dst, 0))
        os._exit(0)
    failed = 0
    for pid in children:
        _, status = os.waitpid(pid, 0)
        failed += status != 0
    if failed:
        sys.exit("%d sender processes failed" % failed)
    print("SENT %d %.3f" % (flows, time.monotonic() - started))


if __name__ == "__main__":
    main()
