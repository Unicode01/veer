#!/usr/bin/env python3
"""Connections of a known number for the devices page rig (rates.sh), and
live connections for the block check (block.sh).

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
  flows.py ticks PORT          TCP on PORT sends each connection a line with
                               a counter every 20 ms; UDP on PORT+1 echoes.
                               Prints "accept PEER" and "end PEER REASON T"
                               (T: time.time() when a send failed). Runs
                               until killed.
  flows.py watch HOST PORT     reads the ticks of one connection; prints
                               "T SEQ" per line and "T end REASON" when the
                               connection ends. Runs until it ends or is
                               killed.
  flows.py udpping HOST PORT   a datagram to HOST:PORT+1 every 20 ms; prints
                               "T" for each echo. Runs until killed.
  flows.py probe HOST PORT     a new connection: "ok MS" once its first tick
                               arrived (within 2 s), else "fail REASON".
  flows.py follow HOST PORT    like watch, but tries to connect every 0.2 s
                               until it works and again after each end;
                               prints "T connected" per connection. Runs
                               until killed.
"""
import os
import select
import socket
import sys
import threading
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


def ticks(port):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port))
    tcp.listen(64)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port + 1))

    def echo():
        while True:
            data, peer = udp.recvfrom(2048)
            udp.sendto(data, peer)

    def feed(conn, peer):
        seq = 0
        try:
            while True:
                conn.sendall(b"%d\n" % seq)
                seq += 1
                time.sleep(0.02)
        except OSError as err:
            print("end %s:%d %s %.3f" % (peer[0], peer[1], type(err).__name__, time.time()), flush=True)
        conn.close()

    threading.Thread(target=echo, daemon=True).start()
    while True:
        conn, peer = tcp.accept()
        print("accept %s:%d" % peer, flush=True)
        threading.Thread(target=feed, args=(conn, peer), daemon=True).start()


def watch(host, port):
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(None)
    buf = b""
    while True:
        try:
            data = s.recv(4096)
        except OSError as err:
            print("%.3f end %s" % (time.time(), type(err).__name__), flush=True)
            return
        if not data:
            print("%.3f end eof" % time.time(), flush=True)
            return
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            print("%.3f %s" % (time.time(), line.decode()), flush=True)


def follow(host, port):
    while True:
        try:
            s = socket.create_connection((host, port), timeout=0.3)
        except OSError:
            time.sleep(0.2)
            continue
        print("%.3f connected" % time.time(), flush=True)
        s.settimeout(None)
        buf = b""
        while True:
            try:
                data = s.recv(4096)
            except OSError as err:
                print("%.3f end %s" % (time.time(), type(err).__name__), flush=True)
                break
            if not data:
                print("%.3f end eof" % time.time(), flush=True)
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                print("%.3f %s" % (time.time(), line.decode()), flush=True)
        s.close()
        time.sleep(0.1)


def udpping(host, port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.connect((host, port + 1))
    u.setblocking(False)
    while True:
        try:
            u.send(b"p")
        except OSError:
            pass
        end = time.time() + 0.02
        while True:
            left = end - time.time()
            if left <= 0:
                break
            ready, _, _ = select.select([u], [], [], left)
            if not ready:
                break
            try:
                u.recv(64)
                print("%.3f" % time.time(), flush=True)
            except OSError:
                pass


def probe(host, port):
    start = time.time()
    try:
        s = socket.create_connection((host, port), timeout=2)
        s.settimeout(max(0.1, 2 - (time.time() - start)))
        if not s.recv(64):
            raise OSError("eof")
        print("ok %.0f" % ((time.time() - start) * 1000))
    except OSError as err:
        print("fail %s" % (type(err).__name__ if str(err) == "" else str(err)))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        serve(int(sys.argv[2]))
    elif cmd == "hold":
        hold(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
    elif cmd == "burst":
        burst(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    elif cmd == "ticks":
        ticks(int(sys.argv[2]))
    elif cmd == "watch":
        watch(sys.argv[2], int(sys.argv[3]))
    elif cmd == "udpping":
        udpping(sys.argv[2], int(sys.argv[3]))
    elif cmd == "follow":
        follow(sys.argv[2], int(sys.argv[3]))
    elif cmd == "probe":
        probe(sys.argv[2], int(sys.argv[3]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
