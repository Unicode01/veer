#!/usr/bin/env python3
"""A fake upstream DNS server for the dns_core box test.

usage: fakedns.py <address> <port> <log file> [A prefix]

Answers over UDP and TCP and writes one line per query to the log
("udp a1.test A"), so the test can count what reached the upstream.
The first label of the name picks the answer:

  nx*      NXDOMAIN with an SOA (TTL 60, MINIMUM 60)
  big*     over UDP only the TC flag; over TCP 40 A records
  slow*    the answer 300 ms late
  ttl5*    an A record with TTL 5
  refuse*  REFUSED
  other    A 192.0.2.N (<A prefix>.N when given) or AAAA 2001:db8::N with TTL 300 (N from the name;
           TTL 3600 under bench.test, whose runs outlast 300 s);
           any other type: no records, with an SOA
"""
import socket
import struct
import sys
import threading
import time

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 65: "HTTPS"}
OWNER = b"\xc0\x0c"


def read_question(message):
    labels, at = [], 12
    while True:
        size = message[at]
        at += 1
        if size == 0:
            break
        labels.append(message[at:at + size].decode("ascii", "replace").lower())
        at += size
    qtype, qclass = struct.unpack("!HH", message[at:at + 4])
    return ".".join(labels), qtype, message[12:at + 4]


def record(rtype, ttl, rdata):
    return OWNER + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def soa():
    return record(6, 60, b"\x02ns\x00\x00" + struct.pack("!IIIII", 1, 3600, 600, 86400, 60))


def respond(message, over_tcp, log):
    ident, flags = struct.unpack("!HH", message[:4])
    name, qtype, question = read_question(message)
    with log_lock:
        log.write("%s %s %s\n" % ("tcp" if over_tcp else "udp", name, TYPES.get(qtype, str(qtype))))
        log.flush()
    first = name.split(".")[0]
    number = sum(name.encode()) % 250 + 1
    rcode, extra, answers, authority = 0, 0, [], []
    if first.startswith("nx"):
        rcode, authority = 3, [soa()]
    elif first.startswith("refuse"):
        rcode = 5
    elif first.startswith("big"):
        if over_tcp:
            answers = [record(1, 300, bytes([192, 0, 2, n + 1])) for n in range(40)]
        else:
            extra = 0x0200
    elif qtype == 1:
        ttl = 5 if first.startswith("ttl5") else 3600 if name.endswith(".bench.test") else 300
        answers = [record(1, ttl, A_PREFIX + bytes([number]))]
    elif qtype == 28:
        answers = [record(28, 300, bytes.fromhex("20010db8") + bytes(11) + bytes([number]))]
    else:
        authority = [soa()]
    if first.startswith("slow"):
        time.sleep(0.3)
    header = struct.pack("!HHHHHH", ident, 0x8080 | (flags & 0x0110) | extra | rcode, 1, len(answers), len(authority), 0)
    return header + question + b"".join(answers) + b"".join(authority)


def serve_udp(address, port, log):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.bind((address, port))
    while True:
        message, peer = sock.recvfrom(4096)
        try:
            sock.sendto(respond(message, False, log), peer)
        except Exception as err:  # a malformed query is the test's problem, not the server's
            sys.stderr.write("udp: %r\n" % (err,))


def read_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def serve_tcp(address, port, log):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen(64)
    while True:
        conn, _ = listener.accept()
        try:
            conn.settimeout(5)
            while True:
                header = read_exact(conn, 2)
                if header is None:
                    break
                message = read_exact(conn, struct.unpack("!H", header)[0])
                if message is None:
                    break
                reply = respond(message, True, log)
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        except Exception as err:
            sys.stderr.write("tcp: %r\n" % (err,))
        finally:
            conn.close()


if __name__ == "__main__":
    address, port, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    A_PREFIX = bytes(int(part) for part in (sys.argv[4] if len(sys.argv) > 4 else "192.0.2").split("."))
    log_lock = threading.Lock()
    log_file = open(log_path, "a")
    threading.Thread(target=serve_tcp, args=(address, port, log_file), daemon=True).start()
    serve_udp(address, port, log_file)
