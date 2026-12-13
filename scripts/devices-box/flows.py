#!/usr/bin/env python3
"""Connections of a known number for the devices page rig (rates.sh).

  flows.py serve PORT          TCP on PORT holds every connection it
                               accepts; UDP on PORT+1 swallows datagrams.
                               Runs until killed.
  flows.py hold HOST PORT TCP UDP UNTIL
                               opens TCP connections to HOST:PORT and UDP
                               flows (one socket each, one datagram) to
                               HOST:PORT+1, prints "held TCP UDP", and keeps
                               them until the file UNTIL exists.
  flows.py burst HOST PORT N FIRST
                               one datagram to HOST:PORT+1 from each source
                               port FIRST..FIRST+N-1, then exits: N UDP flows.
"""
import os
import select
import socket
import sys
import time


def serve(port):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port))
    tcp.listen(1024)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port + 1))
    held = []
    while True:
        ready, _, _ = select.select([tcp, udp] + held, [], [], 1.0)
        for s in ready:
            if s is tcp:
                conn, _ = tcp.accept()
                conn.sendall(b"x")
                held.append(conn)
            elif s is udp:
                udp.recvfrom(2048)
            else:
                try:
                    data = s.recv(2048)
                except OSError:
                    data = b""
                if not data:
                    held.remove(s)
                    s.close()


def hold(host, port, tcp_count, udp_count, until):
    socks = []
    for _ in range(tcp_count):
        s = socket.create_connection((host, port), timeout=5)
        if s.recv(1) != b"x":
            raise SystemExit("no greeting")
        s.sendall(b"y")
        socks.append(s)
    for _ in range(udp_count):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.connect((host, port + 1))
        u.send(b"u")
        socks.append(u)
    print("held %d %d" % (tcp_count, udp_count), flush=True)
    while not os.path.exists(until):
        time.sleep(0.2)
    for s in socks:
        s.close()


def burst(host, port, count, first):
    sent = 0
    for sport in range(first, first + count):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            u.bind(("0.0.0.0", sport))
            u.sendto(b"b", (host, port + 1))
            sent += 1
        except OSError:
            pass
        u.close()
        if sent % 500 == 0:
            time.sleep(0.01)
    print("sent %d" % sent, flush=True)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        serve(int(sys.argv[2]))
    elif cmd == "hold":
        hold(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
    elif cmd == "burst":
        burst(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
